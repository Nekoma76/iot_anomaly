"""
Парное сравнение Isolation Forest и One-Class SVM для обнаружения аномалий в сетевом трафике IoT.
Проект: «Парное сравнение методов обнаружения аномалий в сетевом трафике IoT» (Кайрат С., Сейтказы С., 2026).

Режимы запуска:
  python main.py --data ПУТЬ_К_N-BaIoT       реальный эксперимент на наборе N-BaIoT (CSV-файлы)
  python main.py --demo                     демонстрация на синтетических данных (НЕ реальные результаты)
  python main.py --table data/pr4_conditional.csv
                                            только статистический анализ готовой таблицы TP/FP (как в ПР-4)
Общие параметры: --blocks 20 --normal 900 --anomaly 100 --seed 42 --lang ru|kz --out results
"""
import argparse
import os
import re
import sys
import time
import tracemalloc
from glob import glob

import numpy as np
import pandas as pd
from scipy import stats

# ---------------------------------------------------------------- тексты вывода (ru / kz)
TXT = {
    'ru': dict(
        f1_title='F1 по тестовым блокам', dev_title='Средний F1 по устройствам', diff_title='Парная разность: IF − SVM', block='Номер тестового блока',
        diff_y='Разность, процентных пунктов', pos_neg='Положительное значение — преимущество IF; отрицательное — SVM',
        demo_note='Синтетические демо-данные • не реальные результаты', table_note='Условные учебные данные (ПР-4)',
        real_note='Набор N-BaIoT', mean='Среднее F1, %', median='Медиана F1, %', sd='Стандартное отклонение, п.п.',
        mn='Минимум F1, %', mx='Максимум F1, %', prec='Precision, %', rec='Recall, %', fpr='FPR, %',
        fit='Время обучения (среднее по устройствам), с', pred='Время обработки блока, мс', mem='Пиковая память при обучении, МБ', AUC='ROC-AUC по блокам (без порога), среднее %', F1_meanstd='F1 при пороге статьи N-BaIoT (среднее − ст. откл.), среднее %', size='Размер модели, МБ',
        res='РЕЗУЛЬТАТЫ', stats='СТАТИСТИЧЕСКАЯ ПРОВЕРКА', wins='IF выше в {a} из {n} блоков, SVM выше в {b}, равных {c}',
        sign='Точный критерий знаков (двусторонний): p {p}', wil='Критерий Уилкоксона (двусторонний): W = {w}, p {p}',
        diff='Средняя парная разность: {d} п.п., 95% ДИ [{lo}; {hi}]', h0rej='H0 отвергается при α = 0,05',
        h0keep='H0 не отвергается при α = 0,05', saved='Файлы сохранены в папке'),
    'kz': dict(
        f1_title='Тест блоктары бойынша F1', dev_title='Құрылғылар бойынша орташа F1', diff_title='Жұптық айырма: IF − SVM', block='Тест блогының нөмірі',
        diff_y='Айырма, пайыздық тармақ', pos_neg='Оң мән — IF басымдығы; теріс мән — SVM басымдығы',
        demo_note='Синтетикалық демо-деректер • нақты нәтиже емес', table_note='Шартты оқу деректері (ПЖ-4)',
        real_note='N-BaIoT жиынтығы', mean='Орташа F1, %', median='Медиана F1, %', sd='Стандарттық ауытқу, п.т.',
        mn='Минимум F1, %', mx='Максимум F1, %', prec='Precision, %', rec='Recall, %', fpr='FPR, %',
        fit='Оқыту уақыты (құрылғылар бойынша орташа), с', pred='Блокты өңдеу уақыты, мс', mem='Оқыту кезіндегі ең жоғары жад, МБ', AUC='Блоктар бойынша ROC-AUC (шексіз), орташа %', F1_meanstd='N-BaIoT мақаласының шегі бойынша F1 (орташа − ст. ауытқу), орташа %', size='Модель көлемі, МБ',
        res='НӘТИЖЕЛЕР', stats='СТАТИСТИКАЛЫҚ ТЕКСЕРУ', wins='IF {n} блоктың {a}-інде жоғары, SVM {b}-інде, тең {c}',
        sign='Дәл белгі тесті (екіжақты): p {p}', wil='Уилкоксон тесті (екіжақты): W = {w}, p {p}',
        diff='Орташа жұптық айырма: {d} п.т., 95% СИ [{lo}; {hi}]', h0rej='H0 α = 0,05 деңгейінде теріске шығарылады',
        h0keep='H0 α = 0,05 деңгейінде теріске шығарылмайды', saved='Файлдар сақталған қалта'),
}


def fmt(x, nd=2):
    return f'{x:.{nd}f}'.replace('.', ',')


def fmt_p(p):
    return '< 0,0001' if p < 0.0001 else '= ' + fmt(p, 4)


# ---------------------------------------------------------------- загрузка данных
def load_nbaiot(path):
    """Находит файлы N-BaIoT в двух распространённых видах:
    1) исходный UCI: <устройство>/benign_traffic.csv, <устройство>/mirai_attacks/*.csv, gafgyt_attacks/*.csv
       (или папки mirai/ и gafgyt/);
    2) Kaggle: 1.benign.csv, 1.mirai.ack.csv, 1.gafgyt.combo.csv ...
    Данные не загружаются сразу: возвращается {устройство: (файлы benign, файлы атак)},
    читаются они по одному устройству, чтобы хватило памяти."""
    files = glob(os.path.join(path, '**', '*.csv'), recursive=True)
    if not files:
        raise ValueError(f'В папке {path} не найдено CSV-файлов N-BaIoT')
    dev = {}
    for f in sorted(files):
        name = os.path.basename(f).lower()
        m = re.match(r'^(\d+)\.', name)
        if m:
            device = 'device_' + m.group(1)
        else:
            rel = os.path.relpath(f, path).split(os.sep)
            device = rel[0] if len(rel) > 1 else 'device'
            if device in ('mirai_attacks', 'gafgyt_attacks', 'mirai', 'gafgyt'):
                device = 'device'
        b, a = dev.setdefault(device, ([], []))
        (b if 'benign' in name else a).append(f)
    out = {d: v for d, v in dev.items() if v[0] and v[1]}
    if not out:
        raise ValueError('Не удалось найти для одного устройства и нормальный трафик, и атаки')
    return out


def read_device(files):
    """Читает файлы одного устройства в float32. Порядок строк нормального трафика сохраняется (это порядок времени)."""
    benign_files, attack_files = files
    rd = lambda f: pd.read_csv(f, dtype=np.float32).replace([np.inf, -np.inf], np.nan).dropna()
    b = pd.concat([rd(f) for f in benign_files], ignore_index=True)
    a = pd.concat([rd(f) for f in attack_files], ignore_index=True)
    return b, a[b.columns]


def n_benign(files):
    return sum(sum(1 for _ in open(f, 'rb')) - 1 for f in files[0])


def make_demo(seed, n_dev=3, n_feat=20):
    """Синтетические «IoT-подобные» данные: коррелированный нормальный трафик и три типа атак.
    Нужны только для проверки работы программы."""
    rng = np.random.default_rng(seed)
    out = {}
    for d in range(n_dev):
        A = rng.normal(0, 1, (n_feat, n_feat)) / np.sqrt(n_feat)
        cov = A @ A.T + np.eye(n_feat) * 0.3
        mu = rng.normal(0, 1, n_feat)
        benign = rng.multivariate_normal(mu, cov, 30000)
        atk = []
        for k, (shift, scale) in enumerate([(4.0, 1.0), (2.5, 3.0), (5.5, 0.6)]):
            direction = rng.normal(0, 1, n_feat)
            direction /= np.linalg.norm(direction)
            x = rng.multivariate_normal(mu, cov * scale, 4000) + shift * direction * np.sqrt(n_feat) * 0.35
            atk.append(x)
        cols = [f'f{i}' for i in range(n_feat)]
        out[f'demo_device_{d + 1}'] = (pd.DataFrame(benign, columns=cols), pd.DataFrame(np.vstack(atk), columns=cols))
    return out


# ---------------------------------------------------------------- построение блоков и модели
def allocate_blocks(data, n_blocks):
    """Пропорциональное стратифицированное распределение блоков по устройствам (по объёму нормального трафика)."""
    sizes = {d: (len(data[d][0]) if isinstance(data[d][0], pd.DataFrame) else n_benign(data[d])) for d in sorted(data)}
    total = sum(sizes.values())
    raw = {d: n_blocks * v / total for d, v in sizes.items()}
    alloc = {d: max(1, int(np.floor(v))) for d, v in raw.items()}
    while sum(alloc.values()) < n_blocks:          # остаток — устройствам с наибольшей дробной частью
        d = max(raw, key=lambda k: raw[k] - alloc[k])
        alloc[d] += 1
    while sum(alloc.values()) > n_blocks:
        d = max(alloc, key=lambda k: alloc[k])
        alloc[d] -= 1
    return alloc


def run_experiment(data, args, rng, log=print):
    """Для каждого устройства отдельно (как в исследовании N-BaIoT):
    нормальный трафик по порядку записей (по времени) делится на обучение 60%, настройку порога 10%, тест 30%;
    обе модели обучаются на одной и той же случайной подвыборке обучающей части;
    порог каждой модели — квантиль её оценок на настроечной части (ожидаемая доля ложных тревог = --target-fpr);
    тестовые блоки: случайные непересекающиеся окна по --normal подряд идущих нормальных записей
    + --anomaly случайных записей атак этого же устройства (без повторов между блоками)."""
    import pickle
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    from sklearn.svm import OneClassSVM
    from sklearn.metrics import roc_auc_score

    alloc = allocate_blocks(data, args.blocks)
    rows, res, info = [], {'IF': [], 'SVM': []}, []
    block_id = 0
    for di, d in enumerate(sorted(data), 1):
        log(f'[{di}/{len(data)}] {d}: чтение данных / деректерді оқу...')
        b, a = data[d] if isinstance(data[d][0], pd.DataFrame) else read_device(data[d])
        b, a = b.to_numpy(np.float64), a.to_numpy(np.float32)
        n = len(b)
        i1, i2 = int(n * 0.6), int(n * 0.7)
        train, tune, test = b[:i1], b[i1:i2], b[i2:]
        k = alloc[d]
        n_win = len(test) // args.normal
        if k > n_win or k * args.anomaly > len(a):
            raise ValueError(f'Устройство {d}: не хватает данных на {k} блоков. Уменьшите число блоков или их размер.')
        wins = np.sort(rng.choice(n_win, k, replace=False))
        att_idx = rng.permutation(len(a))[:k * args.anomaly]
        fit_set = train if len(train) <= args.max_train else train[rng.choice(len(train), args.max_train, replace=False)]
        scaler = StandardScaler().fit(train)
        Xfit, Xtu = scaler.transform(fit_set), scaler.transform(tune)
        info.append(dict(device=d, benign=n, attacks=len(a), train=len(train), fit=len(fit_set), tune=len(tune),
                         test=len(test), blocks=k))
        models = {
            'IF': IsolationForest(n_estimators=args.trees, random_state=args.seed, n_jobs=1),
            'SVM': OneClassSVM(kernel='rbf', nu=args.nu, gamma='scale'),
        }
        fitted = {}
        log(f'[{di}/{len(data)}] {d}: обучение / оқыту (IF, SVM), блоков: {k}')
        for name, model in models.items():
            tracemalloc.start()
            t0 = time.perf_counter()
            model.fit(Xfit)
            fit_s = time.perf_counter() - t0
            peak = tracemalloc.get_traced_memory()[1] / 2 ** 20
            tracemalloc.stop()
            s_tu = model.score_samples(Xtu)
            thr = np.quantile(s_tu, args.target_fpr)          # основное правило: доля ложных тревог на настройке
            thr2 = s_tu.mean() - s_tu.std()                   # правило статьи N-BaIoT: среднее ± стандартное отклонение
            size_mb = len(pickle.dumps(model)) / 2 ** 20
            res[name].append(dict(device=d, fit_s=fit_s, mem_mb=peak, size_mb=size_mb))
            fitted[name] = (model, thr, thr2)
        for j, w in enumerate(wins):
            block_id += 1
            normal = test[w * args.normal:(w + 1) * args.normal]
            atk = a[att_idx[j * args.anomaly:(j + 1) * args.anomaly]].astype(np.float64)
            X = scaler.transform(np.vstack([normal, atk]))
            y = np.r_[np.zeros(len(normal), int), np.ones(len(atk), int)]
            for name, (model, thr, thr2) in fitted.items():
                t0 = time.perf_counter()
                sc = model.score_samples(X)
                pred = (sc < thr).astype(int)
                ms = (time.perf_counter() - t0) * 1000
                alt = counts(y, (sc < thr2).astype(int))
                rows.append(dict(block=block_id, device=d, method=name, pred_ms=ms, **counts(y, pred),
                                 AUC=100 * roc_auc_score(y, -sc),
                                 F1_meanstd=100 * 2 * alt['TP'] / (2 * alt['TP'] + alt['FP'] + alt['FN'])))
        del b, a, train, tune, test
    agg = {m: dict(fit_s=np.mean([r['fit_s'] for r in v]), mem_mb=np.mean([r['mem_mb'] for r in v]),
                   size_mb=np.mean([r['size_mb'] for r in v])) for m, v in res.items()}
    return pd.DataFrame(rows), agg, pd.DataFrame(info), res


def counts(y, pred):
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    return dict(TP=tp, FP=fp, FN=fn, TN=tn)


def add_metrics(df):
    df = df.copy()
    df['precision'] = 100 * df.TP / (df.TP + df.FP).where(lambda s: s > 0, np.nan)
    df['recall'] = 100 * df.TP / (df.TP + df.FN)
    df['F1'] = 100 * 2 * df.TP / (2 * df.TP + df.FP + df.FN)
    df['FPR'] = 100 * df.FP / (df.FP + df.TN)
    return df


# ---------------------------------------------------------------- статистика
def analyse(df, L, col='F1'):
    w = df.pivot(index='block', columns='method', values=col)
    d = (w['IF'] - w['SVM']).to_numpy()
    pos, neg, tie = int((d > 0).sum()), int((d < 0).sum()), int((d == 0).sum())
    sign_p = stats.binomtest(pos, pos + neg, 0.5).pvalue if pos + neg else 1.0
    try:
        wres = stats.wilcoxon(d[d != 0])
        wil = (float(wres.statistic), float(wres.pvalue))
    except ValueError:
        wil = (float('nan'), float('nan'))
    n = len(d)
    se = d.std(ddof=1) / np.sqrt(n)
    tcrit = stats.t.ppf(0.975, n - 1)
    lines = [L['stats'] + ('' if col == 'F1' else f' — {col}'), '-' * 60,
             L['wins'].format(a=pos, b=neg, c=tie, n=n),
             L['sign'].format(p=fmt_p(sign_p)),
             L['wil'].format(w=fmt(wil[0], 1), p=fmt_p(wil[1])),
             L['diff'].format(d=fmt(d.mean()), lo=fmt(d.mean() - tcrit * se), hi=fmt(d.mean() + tcrit * se)),
             L['h0rej'] if sign_p < 0.05 else L['h0keep']]
    return lines, d


def describe(df, L, res=None):
    rows = []
    for key, col in (('mean', 'F1'), ('median', 'F1'), ('sd', 'F1'), ('mn', 'F1'), ('mx', 'F1'),
                     ('prec', 'precision'), ('rec', 'recall'), ('fpr', 'FPR')):
        vals = []
        for m in ('IF', 'SVM'):
            x = df[df.method == m][col]
            v = {'mean': x.mean(), 'median': x.median(), 'sd': x.std(ddof=1), 'mn': x.min(), 'mx': x.max()}.get(key, x.mean())
            vals.append(fmt(v))
        rows.append([L[key]] + vals)
    if res:
        rows.append([L['fit'], fmt(res['IF']['fit_s'], 3), fmt(res['SVM']['fit_s'], 3)])
        rows.append([L['mem'], fmt(res['IF']['mem_mb'], 1), fmt(res['SVM']['mem_mb'], 1)])
        rows.append([L['size'], fmt(res['IF']['size_mb'], 2), fmt(res['SVM']['size_mb'], 2)])
        rows.append([L['pred'], fmt(df[df.method == 'IF'].pred_ms.mean()), fmt(df[df.method == 'SVM'].pred_ms.mean())])
    width = max(len(r[0]) for r in rows) + 2
    out = [L['res'], '-' * 60, f"{'':<{width}}{'Isolation Forest':>18}{'One-Class SVM':>16}"]
    out += [f'{r[0]:<{width}}{r[1]:>18}{r[2]:>16}' for r in rows]
    return out


# ---------------------------------------------------------------- графики в стиле ОНИРС 5
def _fig(figsize=(10, 5)):
    import logging
    from matplotlib.figure import Figure
    import matplotlib
    logging.getLogger('matplotlib.font_manager').setLevel(logging.ERROR)
    matplotlib.rcParams['font.family'] = ['Times New Roman', 'Liberation Serif', 'DejaVu Serif']
    return Figure(figsize=figsize, dpi=100)


def _clean(ax):
    ax.grid(axis='y', color='#cccccc'); ax.set_axisbelow(True)
    for s in ('top', 'right'):
        ax.spines[s].set_visible(False)


def fig_f1(df, L, note, col='F1', title=None):
    """Точечный график F1 (или другого показателя) по блокам: ● IF, □ SVM."""
    fig = _fig(); ax = fig.add_subplot(111)
    w = df.pivot(index='block', columns='method', values=col)
    b = w.index.to_numpy()
    ax.vlines(b, w['SVM'], w['IF'], color='#999999', lw=1.2, zorder=1)
    ax.scatter(b, w['IF'], s=70, color='black', zorder=3, label='Isolation Forest')
    ax.scatter(b, w['SVM'], s=70, marker='s', facecolor='white', edgecolor='black', lw=1.3, zorder=3, label='One-Class SVM')
    lo = np.floor(min(w.min()) / 5) * 5
    ax.set_ylim(lo, 102); ax.set_yticks(np.arange(lo, 101, 5 if lo >= 70 else 20)); ax.set_xticks(b)
    ax.set_xlabel(L['block'], fontsize=14)
    ax.set_title((title or L['f1_title']) + '\n', fontsize=18)
    ax.text(0.5, 1.02, note, transform=ax.transAxes, ha='center', fontsize=12)
    ax.text(-0.02, 1.02, ('F1' if col == 'F1' else col) + ', %', transform=ax.transAxes, ha='left', fontsize=13)
    _clean(ax)
    ax.legend(frameon=False, ncol=2, loc='upper center', bbox_to_anchor=(0.5, -0.13), fontsize=13)
    fig.tight_layout()
    return fig


def fig_diff(d, L, note):
    """Столбцы парной разности IF − SVM: серые вверх — IF лучше, белые вниз — SVM лучше."""
    fig = _fig(); ax = fig.add_subplot(111)
    b = np.arange(1, len(d) + 1)
    ax.bar(b, d, color=['#555555' if v > 0 else 'white' for v in d], edgecolor='black', lw=1.2, width=0.55)
    ax.axhline(0, color='black', lw=1.5)
    top, bot = max(1.0, d.max()), min(-1.0, d.min())
    pad = 0.12 * (top - bot)
    ax.set_ylim(bot - pad, top + pad)
    ax.set_xticks(b); ax.set_xlabel(L['block'], fontsize=14)
    ax.set_title(f"{L['diff_title']}\n", fontsize=18)
    ax.text(0.5, 1.02, note, transform=ax.transAxes, ha='center', fontsize=12)
    ax.text(-0.02, 1.02, L['diff_y'], transform=ax.transAxes, ha='left', fontsize=13)
    _clean(ax)
    fig.text(0.5, 0.01, L['pos_neg'], ha='center', fontsize=12)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    return fig


def fig_devices(df, L, note):
    """Средний F1 и AUC каждого метода по устройствам (только для реальных данных)."""
    fig = _fig(); ax = fig.add_subplot(111)
    g = df.groupby(['device', 'method'])['F1'].mean().unstack()
    x = np.arange(len(g))
    ax.bar(x - 0.18, g['IF'], 0.36, color='black', label='Isolation Forest')
    ax.bar(x + 0.18, g['SVM'], 0.36, color='white', edgecolor='black', lw=1.2, label='One-Class SVM')
    for i, (vi, vs) in enumerate(zip(g['IF'], g['SVM'])):
        ax.text(i - 0.18, vi + 1.5, fmt(vi, 1), ha='center', fontsize=10)
        ax.text(i + 0.18, vs + 1.5, fmt(vs, 1), ha='center', fontsize=10)
    ax.set_xticks(x, [s.replace('_', ' ') for s in g.index], fontsize=10)
    ax.set_ylim(0, 110)
    ax.set_title(L['dev_title'] + '\n', fontsize=18)
    ax.text(0.5, 1.02, note, transform=ax.transAxes, ha='center', fontsize=12)
    ax.text(-0.02, 1.02, 'F1, %', transform=ax.transAxes, ha='left', fontsize=13)
    _clean(ax)
    ax.legend(frameon=False, ncol=2, loc='upper center', bbox_to_anchor=(0.5, -0.1), fontsize=12)
    fig.tight_layout()
    return fig


def plots(df, d, L, note, out):
    fig_f1(df, L, note).savefig(os.path.join(out, 'f1_blocks.png'), dpi=180)
    fig_diff(d, L, note).savefig(os.path.join(out, 'diff_blocks.png'), dpi=180)
    if df['device'].nunique() > 1:
        fig_devices(df, L, note).savefig(os.path.join(out, 'f1_devices.png'), dpi=180)


# ---------------------------------------------------------------- весь эксперимент одной функцией
def run_pipeline(mode, source, args, log=print):
    """mode: 'data' (папка N-BaIoT), 'table' (CSV TP/FP), 'demo'. Сохраняет все файлы в args.out
    и возвращает словарь с результатами (используется и командной строкой, и окном программы)."""
    L = TXT[args.lang]
    os.makedirs(args.out, exist_ok=True)
    rng = np.random.default_rng(args.seed)
    res = info = None
    if mode == 'table':
        log('Чтение таблицы / кестені оқу: ' + str(source))
        t = pd.read_csv(source)
        rows = []
        for _, r in t.iterrows():
            for m in ('IF', 'SVM'):
                tp, fp = int(r[f'{m}_TP']), int(r[f'{m}_FP'])
                rows.append(dict(block=int(r['block']), device='-', method=m, TP=tp, FP=fp,
                                 FN=args.anomaly - tp, TN=args.normal - fp, pred_ms=np.nan))
        df, note = pd.DataFrame(rows), L['table_note']
    else:
        if mode == 'demo':
            log('Создание демо-данных / демо-деректер...')
            data = make_demo(args.seed)
        else:
            log('Поиск файлов N-BaIoT / файлдарды іздеу: ' + str(source))
            data = load_nbaiot(source)
            log('Найдено устройств / құрылғылар: ' + ', '.join(sorted(data)))
        note = L['demo_note'] if mode == 'demo' else L['real_note']
        df, res, info, per_dev = run_experiment(data, args, rng, log)
        info.to_csv(os.path.join(args.out, 'split.csv'), index=False)
        pd.DataFrame([dict(method=m, **r) for m, v in per_dev.items() for r in v]).to_csv(
            os.path.join(args.out, 'resources.csv'), index=False, float_format='%.4f')
    log('Статистика / статистика...')
    df = add_metrics(df).sort_values(['block', 'method']).reset_index(drop=True)
    df.to_csv(os.path.join(args.out, 'blocks.csv'), index=False, float_format='%.4f')
    lines, d = analyse(df, L)
    report = describe(df, L, res) + [''] + lines
    tests = {'F1': test_values(df)}
    for extra in ('AUC', 'F1_meanstd'):
        if extra in df:
            e_lines, _ = analyse(df, L, extra)
            means = df.groupby('method')[extra].mean()
            report += ['', f"{L[extra]}: IF {fmt(means['IF'])}, SVM {fmt(means['SVM'])}"] + e_lines
            tests[extra] = test_values(df, extra)
    text = note + '\n\n' + '\n'.join(report) + '\n'
    open(os.path.join(args.out, 'summary.txt'), 'w', encoding='utf-8').write(text)
    log('Графики / графиктер...')
    plots(df, d, L, note, args.out)
    log('Готово / дайын: ' + os.path.abspath(args.out))
    return dict(df=df, d=d, res=res, info=info, note=note, text=text, tests=tests, L=L, out=os.path.abspath(args.out))


def test_values(df, col='F1'):
    """Числа проверки гипотезы для карточек в окне программы."""
    w = df.pivot(index='block', columns='method', values=col)
    d = (w['IF'] - w['SVM']).to_numpy()
    pos, neg = int((d > 0).sum()), int((d < 0).sum())
    p = stats.binomtest(pos, pos + neg, 0.5).pvalue if pos + neg else 1.0
    return dict(mean_if=float(w['IF'].mean()), mean_svm=float(w['SVM'].mean()), pos=pos, neg=neg,
                tie=len(d) - pos - neg, n=len(d), p=float(p), diff=float(d.mean()))


# ---------------------------------------------------------------- запуск
def main():
    ap = argparse.ArgumentParser(description='Парное сравнение Isolation Forest и One-Class SVM на IoT-трафике')
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--data', help='папка с CSV-файлами N-BaIoT')
    g.add_argument('--demo', action='store_true', help='синтетические демо-данные')
    g.add_argument('--table', help='CSV с колонками block,IF_TP,IF_FP,SVM_TP,SVM_FP (анализ без моделей)')
    ap.add_argument('--blocks', type=int, default=20)
    ap.add_argument('--normal', type=int, default=900)
    ap.add_argument('--anomaly', type=int, default=100)
    ap.add_argument('--trees', type=int, default=100, help='число деревьев Isolation Forest')
    ap.add_argument('--nu', type=float, default=0.01, help='параметр nu One-Class SVM')
    ap.add_argument('--target-fpr', type=float, default=0.01, help='доля ложных тревог на настроечной выборке')
    ap.add_argument('--max-train', type=int, default=5000, help='размер обучающей подвыборки (одинаковой для обоих методов)')
    ap.add_argument('--seed', type=int, default=42)
    ap.add_argument('--lang', choices=['ru', 'kz'], default='ru')
    ap.add_argument('--out', default='results')
    args = ap.parse_args()
    mode, source = ('table', args.table) if args.table else (('demo', None) if args.demo else ('data', args.data))
    try:
        r = run_pipeline(mode, source, args, log=lambda m: None)
    except ValueError as e:
        sys.exit(str(e))
    L = r['L']
    print(r['text'])
    print(L['saved'], r['out'], ': blocks.csv, summary.txt, f1_blocks.png, diff_blocks.png')


if __name__ == '__main__':
    main()
