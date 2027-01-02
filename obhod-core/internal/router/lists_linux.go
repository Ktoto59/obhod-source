// SPDX-License-Identifier: GPL-3.0-or-later
package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ktoto59/obhod-source/obhod-core/internal/config"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/core"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/persist"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/resolver"
	"github.com/Ktoto59/obhod-source/obhod-core/internal/transport"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
)

type preparedFile struct {
	ID     string `json:"id"`
	Scope  string `json:"scope"`
	Format string `json:"format"`
	Path   string `json:"path"`
	Sum    string `json:"sha256,omitempty"`
	source string
}
type envelope struct {
	Schema   int             `json:"schema"`
	Revision string          `json:"revision"`
	Base     string          `json:"base"`
	Profile  json.RawMessage `json:"profile"`
	Router   json.RawMessage `json:"router"`
	Files    []preparedFile  `json:"preparedRuleSets"`
}

func sources(s *saved) (*config.ProfileDocument, []preparedFile, time.Duration, error) {
	var d config.ProfileDocument
	b, _ := json.Marshal(envelope{Schema: 1, Revision: s.Active, Profile: s.Profile, Router: s.Options, Files: []preparedFile{}})
	if err := config.Decode(b, &d); err != nil {
		return nil, nil, 0, err
	}
	if d.Router == nil {
		return nil, nil, 0, invalid
	}
	r := d.Profile.Routing
	ttl, err := time.ParseDuration(r.UpdateInterval)
	if err != nil || ttl < time.Hour || ttl > 24*time.Hour {
		return nil, nil, 0, config.Invalid("$.profile.routing.updateInterval", "expected 1h to 24h")
	}
	files := []preparedFile{}
	add := func(id, scope, raw string) error {
		u, err := url.Parse(raw)
		if !config.ID(id) || err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Scheme != "https" && u.Scheme != "http" || len(raw) > 4096 {
			return config.Invalid("$.profile.routing.remoteLists", "invalid URL or list ID")
		}
		ext := strings.ToLower(filepath.Ext(u.Path))
		format := "source"
		if ext == ".srs" {
			format = "binary"
		} else if ext != ".json" {
			return config.Unsupported("$.profile.routing.remoteLists.format")
		}
		path := fmt.Sprintf("%snative-lists/%x%s", run, sha256.Sum256([]byte(raw)), ext)
		files = append(files, preparedFile{ID: id, Scope: scope, Format: format, Path: path, source: raw})
		return nil
	}
	for _, id := range r.PresetIDs {
		if err := add(id, "preset", "https://github.com/itdoginfo/allow-domains/releases/latest/download/"+id+".srs"); err != nil {
			return nil, nil, 0, err
		}
	}
	for _, l := range r.RemoteLists {
		if l.Enabled == nil {
			return nil, nil, 0, invalid
		}
		if *l.Enabled {
			if err := add(l.ID, "remote", l.URL); err != nil {
				return nil, nil, 0, err
			}
		}
	}
	return &d, files, ttl, nil
}
func due(path string, now time.Time, ttl time.Duration) bool {
	info, err := os.Stat(path)
	return err != nil || info.Size() == 0 || info.ModTime().After(now) || now.Sub(info.ModTime()) >= ttl
}
func needsLists(s *saved, now time.Time) bool {
	_, files, ttl, err := sources(s)
	if err != nil {
		return true
	}
	for _, file := range files {
		if due(file.Path, now, ttl) {
			return true
		}
	}
	return false
}
func document(s *saved, rev, base string, download bool) ([]byte, error) {
	d, files, ttl, err := sources(s)
	if err != nil {
		return nil, err
	}
	doc := envelope{Schema: 1, Revision: rev, Base: base, Profile: s.Profile, Router: s.Options, Files: files}
	raw, _ := json.Marshal(doc)
	cfg, err := config.Parse(raw)
	if err != nil {
		return nil, err
	}
	if !download || len(files) == 0 {
		return raw, nil
	}
	left := config.MaxDocument
	// Validate the whole batch before replacing the cache. The journal holds
	// materialized data, so recovery never depends on temporary files.
	dir := run + "native-lists"
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, failed
	}
	staging := ""
	changed := map[string]string{}
	defer func() {
		if staging != "" {
			os.RemoveAll(staging)
		}
	}()
	for i, f := range files {
		if due(f.Path, time.Now(), ttl) {
			if staging == "" {
				staging, err = os.MkdirTemp(dir, ".candidate-")
				if err != nil {
					return nil, failed
				}
			}
			dst := filepath.Join(staging, filepath.Base(f.Path))
			if _, ok := changed[dst]; !ok {
				if err = fetch(cfg, f.source, dst, d.Router.DownloadListsViaProxy, left, false); err != nil {
					return nil, err
				}
				changed[dst] = f.Path
			}
			f.Path = dst
			files[i].Path = dst
		}
		data, err := config.ReadFile(f.Path, left)
		if err != nil {
			return nil, err
		}
		left -= len(data)
		digest := sha256.Sum256(data)
		files[i].Sum = hex.EncodeToString(digest[:])
	}
	if len(changed) > 0 {
		staged, err := json.Marshal(doc)
		if err != nil {
			return nil, invalid
		}
		if r := core.Validate(staged); r.Error != nil {
			return nil, r.Error
		}
		for src, dst := range changed {
			if os.Rename(src, dst) != nil {
				return nil, failed
			}
		}
		for i, f := range files {
			if dst, ok := changed[f.Path]; ok {
				files[i].Path = dst
			}
		}
	}
	return json.Marshal(doc)
}
func feed(s *saved, path string) error {
	if !s.valid() || !strings.HasPrefix(filepath.Clean(path), run) || filepath.Base(path) != "feed" {
		return invalid
	}
	var sub struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(s.Subscription, &sub) != nil {
		return invalid
	}
	raw, err := document(s, s.Active, "", false)
	if err != nil {
		return err
	}
	c, err := config.Parse(raw)
	if err != nil {
		return err
	}
	return fetch(c, sub.URL, path, false, 131072, true)
}
func fetch(c *config.Config, raw, path string, detour bool, limit int, strict bool) error {
	fail := config.Fail("download_failed", "source", "encrypted bootstrap or download failed")
	base := net.Dialer{Control: control.RoutingMark(0x4f4248)}
	resolve := resolver.New(*c.DNS, func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		return base.DialContext(ctx, network, dst.String())
	})
	dial := resolve.Endpoint()
	if detour {
		if len(c.Nodes) == 0 {
			return invalid
		}
		n := c.Nodes[0]
		if len(c.Groups) > 0 {
			for _, member := range c.Nodes {
				if member.ID == c.Groups[0].Selected {
					n = member
					break
				}
			}
		}
		out, err := transport.New(n, "$.nodes", dial)
		if err != nil {
			return err
		}
		defer out.Close()
		dial = out.Dial
		if n.WireGuard != nil {
			dial = resolve.ViaTunnel(n.ID, dial, n.WireGuard.Family == "dual")
		}
	}
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32768, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dial(ctx, "tcp", M.ParseSocksaddr(addr))
	}}
	defer tr.CloseIdleConnections()
	allowed := func(u *url.URL) bool {
		return u.User == nil && u.Hostname() != "" && (u.Scheme == "https" || !strict && u.Scheme == "http")
	}
	req, err := http.NewRequest("GET", raw, nil)
	if err != nil || !allowed(req.URL) {
		return fail
	}
	req.Header.Set("User-Agent", "v2rayN/Obhod")
	client := http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 8 || !allowed(req.URL) {
			return fail
		}
		req.Header.Del("Referer")
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return fail
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > int64(limit) {
		return fail
	}
	data, err := config.Read(resp.Body, limit)
	if err != nil || len(data) == 0 {
		return fail
	}
	if err = persist.Atomic(path, data); err != nil {
		return failed
	}
	return nil
}
