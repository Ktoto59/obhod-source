#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Aggregate benchmark.py raw observations without filtering correctness failures."""
import argparse
from collections import defaultdict
import hashlib
import json
import math
from pathlib import Path
import statistics
from benchstats import percentiles

MIB = 1 << 20
TESTS = ('http','dns','udp')
PHASES = ('before','after')
TAGS = ('idle','large','large2','small','preChanges','held','drained','idleEnd')
FIELDS = ('large','large2','small','small2')

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def require(ok, where):
    if not ok:
        raise ValueError('Inconsistent observations in '+str(where))

def validate(t, key):
    options = t['options']
    updates = t['updates']
    n = options['changes']
    require(len(t['audit']) == n + 3 == updates['changes'] + 3, key)
    require(all(t['audit'][i]['exit'] == dest for i,dest in enumerate(['B','A','A'] + ['B','A']*(n//2))), key)
    require([t[k] for k in ('replaceLarge','replaceLarge2','replaceSmall')] == t['audit'][:3], key)
    changes = t['audit'][3:]
    require(updates['decisionsMs'] == percentiles([r['decisionMs'] for r in changes]), key)
    require(updates['applyingMs'] == percentiles([r['applyMs'] for r in changes if 'applyMs' in r]), key)
    require(updates['backgroundMs'] == percentiles([r[1] for r in updates['background'] if r[2] in ('A','B')]), key)
    incomplete = [i+1 for i,r in enumerate(t['audit']) if r.get('probesAtRestart',50)<50]
    native = t['profile'].startswith('native-')
    require(t['incompleteChecks'] == incomplete, key)
    require(t['restartChecks'] == ('NOT_RUN' if native else 'FAIL' if incomplete else 'PASS'), key)
    if 'early' in t:
        require(t['firstRoute'] == ('FAIL' if t['early'] else 'PASS'), key)
        for event in t['early']:
            require(event['expected'] != event['actual'] and event['ms'] >= 0, key)
            if event['index'] != 1:
                row = t['audit'][event['index']-2]
                require(row['pid'] == event['process'] and row['exit'] == event['expected']
                        and event['ms'] <= row['startMs'], key)
    require(len(updates['transfers']) == 4 and len(t['probeTimesMs']) >= 50, key)
    require(updates['savedTransfers'] == sum(item['ok'] for item in updates['transfers']), key)
    require(updates['backgroundErrors'] == sum(item[2] not in ('A','B') for item in updates['background']), key)
    require(t['continuity'] == ('PASS' if updates['savedTransfers']==4 and not updates['backgroundErrors'] else 'FAIL'), key)
    require(not t.get('early') or t['result']=='FAIL', key)
    ok = not t.get('early')
    for phase in PHASES:
        part = t[phase]
        valid = all(not part[field]['errors'] for field in TESTS)
        require(part['deliveryResult'] == ('PASS' if valid else 'FAIL'), key)
        ok = ok and valid
        for field in TESTS:
            group = part[field]
            require(len(group['errors']) + len(group['rawMs']) == options['samples'], key)
            require(all(math.isfinite(x) and x>=0 for x in group['rawMs']), key)
            require(percentiles(group['rawMs']) == group['ms'], key)
        require(len(part['bulk']['rawMs']) == options['bulk'], key)
    require(t['result'] == ('PASS' if ok else 'FAIL'), key)
    for held in updates['transfers']:
        if held['ok']:
            require(held['bytes'] == t['before']['bulk']['bytesEach'] and held['sha256'] == t['before']['bulk']['sha256'], key)
    samples = {s['tag']:s for s in t['samples']}
    require(all(tag in samples for tag in TAGS), key)
    if native:
        require(len({a['pid'] for a in t['samples']+t['audit']}) == 1, key)
        require(samples['idleEnd']['generation'] == n+4, key)
        require(samples['idleEnd']['oldFlows'] == 0 and samples['held']['oldFlows'] >= 4, key)
        require(samples['idleEnd']['go']['probeTimers'] == 1 and samples['idleEnd']['go']['oldGenerations'] == 0, key)
    return samples

def row(t,key):
    s = validate(t,key)
    changes = t['audit'][3:]
    split = math.ceil(len(changes)*0.8)
    u = t['updates']
    r = dict(binary=t['size']/MIB, start=t['startMs'], peak=t['peak']/MIB,
             large=t['replaceLarge']['decisionMs'], large2=t['replaceLarge2']['decisionMs'],
             small=t['replaceSmall']['decisionMs'], saved=u['savedTransfers'], attempts=len(u['background']),
             failed=u['backgroundErrors'], probes=u['checks'], cpu=u['cpuSeconds'], seconds=u['wallMs']/1000,
             incomplete=len(t['incompleteChecks']), early=len(t.get('early', [])),
             badStarts=len({event['index'] for event in t.get('early',[])}),
             pidCount=len({v['pid'] for v in t['audit']+t['samples']}))
    for name, vals in [('change',changes),('burst',changes[split:]),('paced',changes[:split])]:
        q = percentiles([a['decisionMs'] for a in vals])
        for pct in ('p50','p95','p99','max'):
            r[name+pct] = q.get(pct)
    for pct in ('p50','p95','p99'):
        r['bg'+pct] = u['backgroundMs'].get(pct)
        r['apply'+pct] = u['applyingMs'].get(pct)
    for phase in PHASES:
        for kind in TESTS:
            group = t[phase][kind]
            k = phase+'.'+kind+'.'
            for pct in ('p50','p95','p99'):
                r[k+pct] = group['ms'].get(pct)
            r[k+'errors'] = len(group['errors'])
            r[k+'cpu'] = group['cpuSeconds']
            r[k+'rate'] = group['rate']
        r[phase+'.bulk'] = t[phase]['bulk']['mibSec']['p50']
        r[phase+'.bulkCpu'] = t[phase]['bulk']['cpuSeconds']
    for tag in TAGS:
        m = s[tag]
        g = m.get('go',{})
        k = tag+'.'
        r.update({k+'resident':m.get('rss',m.get('workingSet'))/MIB,
                  k+'private':m['privateBytes']/MIB if 'privateBytes' in m else None,
                  k+'heap':g['heap']/MIB if 'heap' in g else None,
                  k+'alloc':g['totalAlloc']/MIB if 'totalAlloc' in g else None,
                  k+'pause':g['pauseNs']/1e6 if g.get('pauseNs') is not None else None,
                  k+'handles':m.get('handles',m.get('fd')),k+'old':m.get('oldFlows')})
        for field in ('goroutines','mallocs','gc','probeTimers','oldGenerations','heldOutbounds'):
            r[k+field] = g.get(field)
    r['privateMax'] = max((m['privateBytes']/MIB for m in t['samples'] if 'privateBytes' in m), default=None)
    r['handlesMax'] = max(m.get('handles',m.get('fd')) for m in t['samples'])
    return r

def reduce_rows(rows):
    result = {}
    for field in sorted(rows[0]):
        values = [r[field] for r in rows if r[field] is not None]
        if values:
            result[field] = dict(n=len(values), median=statistics.median(values), min=min(values),
                                 max=max(values), total=sum(values), values=values)
    return result

def collect(root):
    groups = defaultdict(list)
    raw = {}
    loads = set()
    for system in ('linux','windows'):
        for f in sorted((root/system).glob('*.json')):
            t = json.loads(f.read_bytes())
            if 'trial' not in t:
                continue
            key = f.relative_to(root).as_posix()
            raw[key] = digest(f)
            groups[system,t['profile']].append((key,t))
    result = []
    for (system,profile), data in groups.items():
        data.sort(key=lambda pair: pair[1]['trial'])
        require(len({v['trial'] for _,v in data}) == len(data), profile)
        full = [(k,t) for k,t in data if 'updates' in t]
        require(len({v['sha256'] for _,v in data})==1, profile)
        for k,t in full:
            opts = {k:v for k,v in t['options'].items() if k not in ('start','repeat')}
            loads.add(json.dumps([opts,*[t[l]['sha256'] for l in FIELDS],t['before']['bulk']['sha256']],sort_keys=True))
        first = data[0][1]
        summary = dict(system=system, profile=profile, os=first['platform'], cpus=first['cpuCount'],
                       version=first['version'].strip(), sha256=first['sha256'],
                       tested=[k for k,_ in data], complete=[k for k,_ in full],
                       outcomes=[dict(path=k, **{f:v.get(f,'NOT_RUN') for f in
                           ('result','continuity','restartChecks','firstRoute')},
                           early=len(v.get('early',[])), completed=len(v.get('audit',[]))) for k,v in data])
        summary['measures'] = reduce_rows([row(t,k) for k,t in full]) if full else {}
        result.append(summary)
    require(len(loads)==1, 'fixtures and options')
    return dict(load=json.loads(next(iter(loads))), groups=result, raw=raw)

def format_value(v, digits):
    if digits == 0 and int(v) != v:
        digits = 1
    return f'{v:.{digits}f}'.replace('.',',')

def cell(measures, field):
    key,digits,*flags = field.split('/')
    metric = measures.get(key)
    if not metric:
        return '—'
    def fmt(n):
        return format_value(metric[n], int(digits))
    if 'sum' in flags:
        return fmt('total')
    center = fmt('median')
    if 'range' in flags and fmt('min')!=fmt('max'):
        center += ' ['+fmt('min')+'–'+fmt('max')+']'
    return center

def markdown(data):
    opts = data['load'][0]
    changes = opts['changes']
    lines = ['# Сравнение на loopback','',
             'В каждой ячейке приведена медиана полных прогонов. В квадратных скобках указан диапазон от минимума до максимума. '
             'Для задержки сначала рассчитаны процентили каждого прогона методом ближайшего ранга, затем взята медиана соответствующих процентилей. '
             'Ошибки, число запросов, сохранённых передач и проверок суммируются. Прочерк означает отсутствие измерения.',
             '',
             'В расчёт включены полные прогоны с ошибками. Прерванные прогоны показаны отдельно в конце. '
             'Все значения, их разброс, имена и контрольные суммы входных JSON находятся в summary.json.',
             '']
    def table(groups, title, col, fields):
        header = ['Вариант']+col.split('|')
        keys = fields.split()
        require(len(header)==len(keys)+1, title)
        lines.extend(['### '+title,'','| '+' | '.join(header)+' |','|---|'+'---:|'*len(keys)])
        for group in groups:
            vals = [cell(group['measures'],key) for key in keys]
            lines.append('| '+group['profile']+' | '+' | '.join(vals)+' |')
        lines.append('')
    for system, osname in [('windows','Windows amd64'),('linux','Linux amd64, WSL2')]:
        groups = [g for g in data['groups'] if g['system']==system]
        if not groups:
            continue
        sample = groups[0]
        lines.extend(['## '+osname,'',sample['os']+', логических процессоров '+str(sample['cpus'])+'.',
                      '', 'Полные прогоны — '+', '.join(g['profile']+' × '+str(len(g['complete'])) for g in groups)+'.',''])
        table(groups,'Старт и замена списка, мс','Готовность|100 → большой|Большой → большой|Большой → 101',
              'start/1/range large/1/range large2/1/range small/1/range')
        table(groups,('Рабочий набор' if system=='windows' else 'RSS')+', МиБ',
              'Бинарник|Простой|Большой список|Его замена|Удержание|Конец|Пик ОС',
              'binary/2 idle.resident/1/range large.resident/1 large2.resident/1 held.resident/1 idleEnd.resident/1 peak/1/range')
        if system=='windows':
            table(groups,'Private bytes, МиБ','Простой|Большой|Замена|Удержание|Конец|Максимум замеров',
                  'idle.private/1/range large.private/1 large2.private/1 held.private/1 idleEnd.private/1 privateMax/1/range')
        table(groups,'От сохранения до верного ответа, мс',
              'p50|p95|p99|Максимум|Серия p50|Серия p99|Внутри apply p50',
              'changep50/2/range changep95/2/range changep99/2/range changemax/2 burstp50/2 burstp99/2 applyp50/2')
        table(groups,'Передача во время '+str(changes)+' изменений за прогон',
              'CPU, с|Время, с|Проверки|Уцелело из 4 × N|Запросы|Ошибки|p50, мс|p95|p99',
              'cpu/3/range seconds/2 probes/0/sum saved/0/sum attempts/0/sum failed/0/sum bgp50/2 bgp95/2 bgp99/2')
        table(groups,'Перезапуски, проверки и выбор выхода',
              'Разных PID за прогон|Старты с неверным выходом|Неверные ответы|Перезапуски с <50 проверками',
              'pidCount/0 badStarts/0/sum early/0/sum incomplete/0/sum')
        for phase,name in [('before','До изменений'),('after','После изменений')]:
            for kind in TESTS:
                k = phase+'.'+kind+'.'
                table(groups,name+' · '+kind.upper(),'p50, мс|p95|p99|Успешных/с|CPU, с|Ошибки',
                      ' '.join(k+item for item in ['p50/3/range','p95/3','p99/3/range','rate/1','cpu/4','errors/0/sum']))
        table(groups,'Передача с SHA-256','До, МиБ/с|CPU, с|После, МиБ/с|CPU, с',
              'before.bulk/1/range before.bulkCpu/3 after.bulk/1/range after.bulkCpu/3')
        for tag,title in [('idle','Простой'),('large2','После второй большой замены'),('idleEnd','Конечный простой')]:
            table(groups,title+' · Go в живом процессе','Heap, МиБ|Выделено, МиБ|Mallocs|GC|Паузы, мс|Горутины',
                  ' '.join(tag+'.'+v for v in ['heap/2','alloc/2','mallocs/0','gc/0','pause/3','goroutines/0']))
        table(groups,'Дескрипторы и отложенное освобождение',
              'Начало|Пик замеров|Конец|Старые потоки|Их поколения|После завершения|Таймеры проверок',
              'idle.handles/0 handlesMax/0 idleEnd.handles/0 held.old/0 held.oldGenerations/0 drained.oldGenerations/0 idleEnd.probeTimers/0')
    lines.extend(['## Результаты по прогонам','',
                  'Колонка «Передача» учитывает короткие запросы до и после изменений и явно зафиксированные ошибки первого выхода. '
                  'Непрерывность проверяется отдельно по четырём долгим загрузкам и фоновым соединениям. '
                  'Проверки после перезапусков применимы к варианту с заменой процесса. '
                  'Для ранних записей без отдельной серии проверки первого ответа указан NOT_RUN.',
                  '', '| Файл | Изменений со списками | Передача | Непрерывность | Проверки после рестарта | Первый выход |',
                  '|---|---:|---|---|---|---|'])
    for group in data['groups']:
        for trial in group['outcomes']:
            name = trial['path']
            lines.append(f'| [{name}]({name}) | '+' | '.join(str(trial[k]) for k in
                         ('completed','result','continuity','restartChecks','firstRoute'))+' |')
    lines.extend(['','## Параметры и границы измерения','',
        f"Один профиль с 50 узлами, два выхода SOCKS5 и период 5 минут. Большой список содержит {opts['large']} доменов. "
        'Одинаковые SHA-256 материалов проверены программно. Замена файла списка предшествует записи конфигурации. '
        'Старт измеряется до первого верного ответа. Время сохранения включает запись конфигурации, IPC либо замену процесса и проверку на новом соединении. '
        'При перезапуске после проверки маршрута стенд ждёт до 0,8 с результатов 50 проверок. Это ожидание входит в длительность серии.',
        '',
        f"Перед каждым видом коротких запросов идёт прогрев из 8 обращений, затем {opts['samples']} измерений на {opts['duration']} с. "
        f"Отдельно выполняются {opts['bulk']} загрузки по 16 МиБ за фазу. После каждого этапа ожидание простоя составляет {opts['idle']} с. "
        f"Интервал между сохранениями {opts['period']} с, последние 20 % изменений идут подряд. При задержке запроса фоновый поток не создаёт второй одновременно.",
        '',
        'CPU учитывает время основного процесса ядра, включая измеренные интервалы до его перезапусков. Работа CLI, оболочки и сервера не включена. '
        'Пик ОС берётся по максимальному счётчику VmHWM или PeakWorkingSetSize за жизнь каждого процесса. '
        'Private bytes и число дескрипторов измерены в контрольных точках. Для sing-box память Go измерена через локальный debug API, для Native через status -metrics. '
        'Mallocs, GC, TotalAlloc и паузы зависят от времени жизни PID. После перезапуска это показатели последнего процесса. '
        'Для sing-box паузы получены из кольца до 256 последних циклов GC. Нулевое время ограничено точностью часов ОС.',''])
    return '\n'.join(lines)

def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('directory',type=Path)
    args = cli.parse_args()
    result = collect(args.directory)
    report = markdown(result)
    (args.directory/'summary.json').write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf8')
    (args.directory/'REPORT.md').write_text(report,encoding='utf8')
    print('Validated',len(result['raw']),'raw records and',len(result['groups']),'series')

if __name__ == '__main__':
    main()
