// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"sync"
	"time"
)

// Events are limited to a level, a fixed message and counters. Never pass
// addresses, paths, request fields, raw errors or connection IDs here.
type Event struct {
	Sequence   uint64    `json:"sequence"`
	Time       time.Time `json:"time"`
	Generation uint64    `json:"generation"`
	Level      string    `json:"level"`
	Message    string    `json:"message"`
}

const eventCapacity = 64

type activity struct {
	mu      sync.Mutex
	events  [eventCapacity]Event
	written uint64
	count   int
}

func rank(level string) int {
	switch level {
	case "debug":
		return 3
	case "info":
		return 2
	case "warn":
		return 1
	default:
		return 0
	}
}

func (e *Engine) record(s *snapshot, level, message string) {
	if rank(level) > rank(s.cfg.LogLevel) {
		return
	}
	a := &e.activity
	a.mu.Lock()
	defer a.mu.Unlock()
	i := a.written % eventCapacity
	a.written++
	a.count = min(a.count+1, eventCapacity)
	a.events[i] = Event{Sequence: a.written, Time: time.Now().UTC(), Generation: s.generation, Level: level, Message: message}
}

func (e *Engine) changeEvent(r Reply) {
	s := e.current.Load()
	switch r.Result {
	case "error":
		e.record(s, "error", "Ядро отклонило изменение или не смогло завершить операцию. Подробности доступны в статусе.")
	case "restart_required":
		e.record(s, "warn", "Новые настройки ожидают подтверждения перезапуска.")
	case "applied":
		e.record(s, "info", "Новое поколение настроек применяется к новым соединениям.")
	case "discarded":
		e.record(s, "info", "Ожидающие настройки отменены.")
	case "noop":
		e.record(s, "debug", "Получены эквивалентные настройки.")
	}
}

func (e *Engine) Events(clear bool) []Event {
	a := &e.activity
	a.mu.Lock()
	defer a.mu.Unlock()
	if clear {
		a.events = [eventCapacity]Event{}
		a.count = 0
		return nil
	}
	result := make([]Event, a.count)
	for i := range result {
		result[i] = a.events[(a.written-uint64(a.count)+uint64(i))%eventCapacity]
	}
	return result
}
