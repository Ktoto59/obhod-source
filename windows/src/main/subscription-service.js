const { randomUUID } = require('node:crypto');
const { validateConfig } = require('../../../shared/profile');
const { loadSubscription, mergeSubscription, connectionIdentity } = require('../../../shared/subscription');

const HOUR = 3600000;
const RETRY = 15 * 60000;
const INTERVALS = [0, 1, 3, 6, 12, 24];

function subscriptionUrl(source) {
  let url;
  try { url = new URL(String(source).trim()); } catch { /* Show a fixed message below. */ }
  if (!url || url.protocol !== 'https:' || url.username || url.password || url.hash || url.href.length > 4096) {
    throw new Error('Укажите HTTPS-ссылку подписки без логина, пароля и фрагмента.');
  }
  return url;
}

function reconcile(profile, previousIds, incoming) {
  const managed = new Set(previousIds);
  const manual = profile.tunnels.filter(tunnel => !managed.has(tunnel.id));
  const previous = profile.tunnels.filter(tunnel => managed.has(tunnel.id));
  const { tunnels } = mergeSubscription(manual, incoming);
  const byIdentity = new Map(previous.map(tunnel => [connectionIdentity(tunnel), tunnel]));
  const matches = tunnels.map(tunnel => byIdentity.get(connectionIdentity(tunnel)));
  const used = new Set(matches.filter(Boolean).map(tunnel => tunnel.id));
  const updated = tunnels.map((tunnel, index) => {
    if (matches[index]) return { ...tunnel, id: matches[index].id };
    const sameName = previous.filter(item => !used.has(item.id) && item.name === tunnel.name && item.type === tunnel.type);
    if (sameName.length === 1 && tunnels.filter(item => item.name === tunnel.name && item.type === tunnel.type).length === 1) {
      return { ...tunnel, id: sameName[0].id };
    }
    return tunnel;
  });
  return {
    profile: validateConfig({ ...profile, tunnels: [...manual, ...updated] }),
    ids: updated.map(tunnel => tunnel.id)
  };
}

class SubscriptionService {
  constructor({ store, fetchImpl, canSave, running, onChange, now = Date.now }) {
    Object.assign(this, { store, fetchImpl, canSave, running, onChange, now });
    this.busy = false;
  }

  view() {
    const { profile, subscription } = this.store.read();
    return {
      ...profile,
      subscriptionRevision: subscription?.revision || '',
      subscriptionIds: subscription?.ids || []
    };
  }

  save(input) {
    const { profile, subscription } = this.store.read();
    const managed = new Set(subscription?.ids || []);
    if ((input.subscriptionRevision || '') !== (subscription?.revision || '')) {
      throw new Error('Список подключений обновился. Откройте его ещё раз.');
    }
    const manual = input.tunnels.filter(tunnel => !managed.has(tunnel.id));
    const tunnels = [...manual, ...profile.tunnels.filter(tunnel => managed.has(tunnel.id))];
    this.store.save({ ...input, tunnels }, subscription);
    return this.view();
  }

  status() {
    const { subscription } = this.store.read();
    return {
      busy: this.busy,
      pending: Boolean(this.pendingProcess && this.running() === this.pendingProcess),
      subscription: subscription && {
        host: new URL(subscription.url).host,
        interval: subscription.interval,
        count: subscription.ids.length,
        revision: subscription.revision,
        checkedAt: subscription.checkedAt,
        nextAt: subscription.nextAt,
        failed: subscription.failed
      }
    };
  }

  schedule() {
    clearTimeout(this.timer);
    const { subscription } = this.store.read();
    if (!subscription?.interval) return;
    const delay = Math.max(1000, subscription.nextAt - this.now());
    this.timer = setTimeout(() => {
      if (this.busy || !this.canSave()) {
        this.timer = setTimeout(() => this.schedule(), 30000);
        this.timer.unref?.();
      } else this.refresh().catch(() => {});
    }, delay);
    this.timer.unref?.();
  }

  changeInterval(interval) {
    if (!INTERVALS.includes(interval)) throw new Error('Выберите период обновления из списка.');
    const { profile, subscription } = this.store.read();
    if (!subscription || this.busy || !this.canSave()) throw new Error('Дождитесь завершения текущей операции.');
    this.store.save(profile, { ...subscription, interval, nextAt: interval ? this.now() + interval * HOUR : 0 });
    this.schedule();
    this.onChange(this.status());
  }

  detach() {
    if (this.busy || !this.canSave()) throw new Error('Дождитесь завершения текущей операции.');
    this.store.save(this.store.load());
    this.schedule();
    this.onChange(this.status());
  }

  async refresh(source) {
    const { profile, subscription } = this.store.read();
    const attaching = source !== undefined;
    const url = attaching ? subscriptionUrl(source).href : subscription?.url;
    if (!url) throw new Error('Сначала подключите подписку.');
    if ((attaching && subscription) || this.busy || !this.canSave()) throw new Error('Дождитесь завершения текущей операции.');
    this.busy = true;
    this.onChange(this.status());
    try {
      const incoming = await loadSubscription(url, {
        fetchImpl: (input, options) => this.fetchImpl(input, { ...options, httpsOnly: true }, profile.routing)
      });
      if (!this.canSave()) throw new Error('Сейчас применяются другие настройки. Повторите обновление.');
      const current = this.store.read();
      const next = reconcile(current.profile, subscription?.ids || [], incoming);
      const changed = JSON.stringify(current.profile.tunnels) !== JSON.stringify(next.profile.tunnels);
      const interval = subscription?.interval ?? 6;
      const stamp = this.now();
      this.store.save(next.profile, {
        url, ids: next.ids, interval, checkedAt: stamp, nextAt: interval ? stamp + interval * HOUR : 0,
        revision: changed || attaching ? randomUUID() : subscription.revision, failed: false
      });
      if (changed) this.pendingProcess = this.running();
      return this.view();
    } catch {
      if (!attaching && this.canSave()) {
        const current = this.store.read();
        const stamp = this.now();
        this.store.save(current.profile, {
          ...subscription, checkedAt: stamp, failed: true, nextAt: subscription.interval ? stamp + RETRY : 0
        });
      }
      throw new Error('Не удалось обновить подписку. Проверьте ссылку и доступ к серверу.');
    } finally {
      this.busy = false;
      this.schedule();
      this.onChange(this.status());
    }
  }
}

module.exports = { SubscriptionService };
