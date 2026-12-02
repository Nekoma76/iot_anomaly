"""
IoT Anomaly Lab — оконное приложение для эксперимента
«Парное сравнение Isolation Forest и One-Class SVM на сетевом трафике IoT».
Кайрат Саламат, Сейтказы Санжар · Satbayev University · 2026

Запуск: python app.py   (или двойной щелчок по run_app.bat)
Вся вычислительная часть находится в main.py; это окно только задаёт параметры,
запускает эксперимент в фоне и показывает результаты.
"""
import os
import queue
import subprocess
import sys
import tarfile
import threading
import traceback
import urllib.request
from types import SimpleNamespace

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import tkinter.font as tkfont

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import main as core  # noqa: E402
import download_nbaiot as dl  # noqa: E402

import matplotlib  # noqa: E402
matplotlib.use('TkAgg')
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg, NavigationToolbar2Tk  # noqa: E402

# ---------------------------------------------------------------- цвета
NAVY, NAVY2 = '#1F3A5F', '#2B4C74'
ACCENT, ACCENT_H = '#2F6B9A', '#24577F'
BG, PANEL, LINE = '#F3F5F8', '#FFFFFF', '#D5DCE4'
INK, MUTED = '#1E2630', '#6B7785'
GOOD, BAD, WARN = '#2E7D4F', '#B5562F', '#9A6A00'

# ---------------------------------------------------------------- тексты интерфейса
UI = {
    'ru': dict(
        app='IoT Anomaly Lab', sub='Isolation Forest vs One-Class SVM · обнаружение атак в трафике IoT',
        s_data='1. Данные', m_data='Набор N-BaIoT (папка с CSV)', m_table='Таблица TP/FP (как в ПР-4)',
        m_demo='Демо (синтетические данные)', browse='Обзор…', download='Скачать N-BaIoT (4 устройства, ~620 МБ)',
        s_params='2. Параметры эксперимента', p_blocks='Число блоков', p_normal='Нормальных записей в блоке',
        p_anomaly='Атак в блоке', p_trees='Деревьев Isolation Forest', p_nu='ν One-Class SVM',
        p_fpr='Доля ложных тревог (порог)', p_train='Обучающая выборка', p_seed='Seed (случайность)',
        s_out='3. Результаты', p_lang='Язык отчёта', p_out='Папка', run='▶  Запустить эксперимент',
        running='Идёт эксперимент…', ready='Готов к запуску', done='Готово', error='Ошибка',
        t_sum='Итоги', t_charts='Графики', t_blocks='Блоки', t_data='Данные и ресурсы', t_log='Журнал',
        k_f1if='F1 · Isolation Forest', k_f1svm='F1 · One-Class SVM', k_wins='Победы IF : SVM',
        k_p='Критерий знаков', k_aucif='AUC · Isolation Forest', k_aucsvm='AUC · One-Class SVM',
        k_fms='F1, порог N-BaIoT', k_diff='Разность F1, IF − SVM',
        sig='значимо (p < 0,05)', nsig='не значимо (p ≥ 0,05)', mean20='среднее по блокам',
        better_if='лучше Isolation Forest', better_svm='лучше One-Class SVM', equal='методы равны',
        empty='Запустите эксперимент — здесь появятся итоги.',
        c_f1='F1 по блокам', c_diff='Парная разность IF − SVM', c_dev='F1 по устройствам', c_auc='AUC по блокам',
        chart='График:', open_out='📂  Открыть папку результатов', split='Как разделены данные',
        resources='Ресурсы по устройствам', no_res='Нет данных: для таблицы ПР-4 модели не обучаются.',
        need_path='Укажите папку с данными N-BaIoT или скачайте их кнопкой выше.',
        need_table='Укажите CSV-файл с таблицей TP/FP.', bad_param='Проверьте параметр: ',
        dl_q='Скачать данные N-BaIoT 4 устройств (~620 МБ архивов, ~2,8 ГБ после распаковки) в папку:',
        dl_done='Данные скачаны и проверены.', dl_check='совпадает с оригиналом', dl_bad='не совпадает: ожидалось',
        hint='Наведите на поле, чтобы увидеть подсказку', lang_ui='Язык окна:',
        cols=dict(block='Блок', device='Устройство', method='Метод', TP='TP', FP='FP', FN='FN', TN='TN',
                  precision='Precision', recall='Recall', F1='F1', AUC='AUC', F1_meanstd='F1 (N-BaIoT)'),
        tips=dict(blocks='Сколько тестовых блоков собрать (пар для сравнения).',
                  normal='Сколько подряд идущих нормальных записей в одном блоке.',
                  anomaly='Сколько случайных записей атак в одном блоке.',
                  trees='Число случайных деревьев в Isolation Forest.',
                  nu='Доля обучающих точек, которую One-Class SVM может оставить за границей.',
                  fpr='Порог выбирается так, чтобы на настроечных данных было столько ложных тревог.',
                  train='Сколько нормальных записей получают обе модели для обучения.',
                  seed='Одинаковый seed — одинаковый результат. Смените, чтобы проверить устойчивость.')),
    'kz': dict(
        app='IoT Anomaly Lab', sub='Isolation Forest пен One-Class SVM · IoT трафигіндегі шабуылдарды анықтау',
        s_data='1. Деректер', m_data='N-BaIoT жиынтығы (CSV қалтасы)', m_table='TP/FP кестесі (ПЖ-4 сияқты)',
        m_demo='Демо (синтетикалық деректер)', browse='Шолу…', download='N-BaIoT жүктеу (4 құрылғы, ~620 МБ)',
        s_params='2. Эксперимент параметрлері', p_blocks='Блоктар саны', p_normal='Блоктағы қалыпты жазбалар',
        p_anomaly='Блоктағы шабуылдар', p_trees='Isolation Forest ағаштары', p_nu='One-Class SVM ν',
        p_fpr='Жалған дабыл үлесі (шек)', p_train='Оқыту таңдамасы', p_seed='Seed (кездейсоқтық)',
        s_out='3. Нәтижелер', p_lang='Есеп тілі', p_out='Қалта', run='▶  Экспериментті бастау',
        running='Эксперимент жүріп жатыр…', ready='Іске қосуға дайын', done='Дайын', error='Қате',
        t_sum='Қорытынды', t_charts='Графиктер', t_blocks='Блоктар', t_data='Деректер мен ресурстар', t_log='Журнал',
        k_f1if='F1 · Isolation Forest', k_f1svm='F1 · One-Class SVM', k_wins='Жеңістер IF : SVM',
        k_p='Белгі тесті', k_aucif='AUC · Isolation Forest', k_aucsvm='AUC · One-Class SVM',
        k_fms='F1, N-BaIoT шегі', k_diff='F1 айырмасы, IF − SVM',
        sig='маңызды (p < 0,05)', nsig='маңызды емес (p ≥ 0,05)', mean20='блоктар бойынша орташа',
        better_if='Isolation Forest жақсы', better_svm='One-Class SVM жақсы', equal='әдістер тең',
        empty='Экспериментті бастаңыз — қорытынды осында шығады.',
        c_f1='Блоктар бойынша F1', c_diff='Жұптық айырма IF − SVM', c_dev='Құрылғылар бойынша F1', c_auc='Блоктар бойынша AUC',
        chart='График:', open_out='📂  Нәтижелер қалтасын ашу', split='Деректер қалай бөлінді',
        resources='Құрылғылар бойынша ресурстар', no_res='Дерек жоқ: ПЖ-4 кестесі үшін модельдер оқытылмайды.',
        need_path='N-BaIoT деректерінің қалтасын көрсетіңіз немесе жоғарыдағы батырмамен жүктеңіз.',
        need_table='TP/FP кестесі бар CSV файлын көрсетіңіз.', bad_param='Параметрді тексеріңіз: ',
        dl_q='4 құрылғының N-BaIoT деректерін (~620 МБ архив, ашқаннан кейін ~2,8 ГБ) мына қалтаға жүктеу:',
        dl_done='Деректер жүктеліп, тексерілді.', dl_check='түпнұсқамен сәйкес', dl_bad='сәйкес емес: күтілген',
        hint='Кеңесті көру үшін өріске меңзерді апарыңыз', lang_ui='Терезе тілі:',
        cols=dict(block='Блок', device='Құрылғы', method='Әдіс', TP='TP', FP='FP', FN='FN', TN='TN',
                  precision='Precision', recall='Recall', F1='F1', AUC='AUC', F1_meanstd='F1 (N-BaIoT)'),
        tips=dict(blocks='Қанша тест блогын жинау керек (салыстыру жұптары).',
                  normal='Бір блоктағы қатар келетін қалыпты жазбалар саны.',
                  anomaly='Бір блоктағы кездейсоқ шабуыл жазбаларының саны.',
                  trees='Isolation Forest-тегі кездейсоқ ағаштар саны.',
                  nu='One-Class SVM шекарадан тыс қалдыра алатын оқыту нүктелерінің үлесі.',
                  fpr='Шек баптау деректерінде осындай жалған дабыл үлесі болатындай таңдалады.',
                  train='Екі модель де оқыту үшін алатын қалыпты жазбалар саны.',
                  seed='Бірдей seed — бірдей нәтиже. Тұрақтылықты тексеру үшін өзгертіңіз.')),
}

PARAMS = [('blocks', 'p_blocks', '20', int), ('normal', 'p_normal', '900', int), ('anomaly', 'p_anomaly', '100', int),
          ('trees', 'p_trees', '100', int), ('nu', 'p_nu', '0.01', float), ('target_fpr', 'p_fpr', '0.01', float),
          ('max_train', 'p_train', '5000', int), ('seed', 'p_seed', '42', int)]
TIPKEY = dict(blocks='blocks', normal='normal', anomaly='anomaly', trees='trees', nu='nu', target_fpr='fpr',
              max_train='train', seed='seed')


def pick_font(root, names, size, weight='normal'):
    fams = set(tkfont.families(root))
    for n in names:
        if n in fams:
            return (n, size, weight)
    return ('TkDefaultFont', size, weight)


class Tip:
    """Подсказка при наведении на поле."""
    def __init__(self, widget, text_fn):
        self.w, self.text_fn, self.tw = widget, text_fn, None
        widget.bind('<Enter>', self.show)
        widget.bind('<Leave>', self.hide)

    def show(self, _):
        x, y = self.w.winfo_rootx() + 10, self.w.winfo_rooty() + self.w.winfo_height() + 4
        self.tw = tk.Toplevel(self.w); self.tw.wm_overrideredirect(True); self.tw.geometry(f'+{x}+{y}')
        tk.Label(self.tw, text=self.text_fn(), bg='#FFFBE8', fg=INK, relief='solid', bd=1, wraplength=280,
                 justify='left', padx=6, pady=4).pack()

    def hide(self, _):
        if self.tw:
            self.tw.destroy(); self.tw = None


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('IoT Anomaly Lab — Isolation Forest vs One-Class SVM')
        self.geometry('1320x840'); self.minsize(1120, 720); self.configure(bg=BG)
        self.f_ui = pick_font(self, ['Segoe UI', 'Helvetica Neue', 'Arial', 'DejaVu Sans'], 10)
        self.f_b = pick_font(self, ['Segoe UI Semibold', 'Segoe UI', 'Arial', 'DejaVu Sans'], 10, 'bold')
        self.f_h = pick_font(self, ['Segoe UI Semibold', 'Segoe UI', 'Arial', 'DejaVu Sans'], 17, 'bold')
        self.f_kpi = pick_font(self, ['Segoe UI Semibold', 'Segoe UI', 'Arial', 'DejaVu Sans'], 18, 'bold')
        self.f_mono = pick_font(self, ['Consolas', 'Cascadia Mono', 'Menlo', 'DejaVu Sans Mono'], 10)
        self.option_add('*Font', self.f_ui)
        self.lang = tk.StringVar(value='ru')
        self.mode = tk.StringVar(value='data')
        self.data_path = tk.StringVar(value=os.path.join(HERE, 'nbaiot_data'))
        self.table_path = tk.StringVar(value=os.path.join(HERE, 'data', 'pr4_conditional.csv'))
        self.out_path = tk.StringVar(value=os.path.join(HERE, 'results'))
        self.rep_lang = tk.StringVar(value='ru')
        self.pv = {k: tk.StringVar(value=v) for k, _, v, _ in PARAMS}
        self.chart = tk.StringVar()
        self.q = queue.Queue()
        self.result = None
        self.busy = False
        self.log_lines = []
        self._style()
        self.build()
        self.after(100, self.poll)

    # ---------------------------------------------------------- оформление
    def t(self, k):
        return UI[self.lang.get()][k]

    def _style(self):
        s = ttk.Style(self)
        s.theme_use('clam')
        s.configure('.', background=BG, foreground=INK, font=self.f_ui)
        s.configure('Panel.TFrame', background=PANEL)
        s.configure('Card.TFrame', background=PANEL, relief='solid', borderwidth=1)
        s.configure('TLabel', background=BG)
        s.configure('Panel.TLabel', background=PANEL, foreground=INK)
        s.configure('Muted.TLabel', background=PANEL, foreground=MUTED)
        s.configure('Sec.TLabel', background=PANEL, foreground=NAVY, font=self.f_b)
        s.configure('TRadiobutton', background=PANEL)
        s.map('TRadiobutton', background=[('active', PANEL)])
        s.configure('TEntry', fieldbackground='white', bordercolor=LINE, lightcolor=LINE, darkcolor=LINE, padding=4)
        s.configure('TCombobox', padding=3)
        s.configure('Run.TButton', background=ACCENT, foreground='white', font=self.f_b, padding=(10, 10),
                    borderwidth=0, focusthickness=0)
        s.map('Run.TButton', background=[('disabled', '#9DB3C8'), ('active', ACCENT_H)])
        s.configure('TButton', padding=(8, 5), background='#E8EDF3', bordercolor=LINE)
        s.map('TButton', background=[('active', '#DCE4EC')])
        s.configure('TNotebook', background=BG, borderwidth=0)
        s.configure('TNotebook.Tab', padding=(16, 8), background='#E3E8EE', foreground=MUTED)
        s.map('TNotebook.Tab', background=[('selected', PANEL)], foreground=[('selected', NAVY)])
        s.configure('Treeview', rowheight=24, fieldbackground='white', bordercolor=LINE)
        s.configure('Treeview.Heading', background='#E8EDF3', foreground=NAVY, font=self.f_b, relief='flat')
        s.configure('Horizontal.TProgressbar', background=ACCENT, troughcolor='#E3E8EE', bordercolor='#E3E8EE')

    # ---------------------------------------------------------- построение окна
    def build(self):
        for w in self.winfo_children():
            w.destroy()
        # шапка
        head = tk.Frame(self, bg=NAVY, height=64)
        head.pack(fill='x')
        tk.Label(head, text=self.t('app'), bg=NAVY, fg='white', font=self.f_h).pack(side='left', padx=(20, 12), pady=12)
        tk.Label(head, text=self.t('sub'), bg=NAVY, fg='#C9D7E6').pack(side='left', pady=12)
        lf = tk.Frame(head, bg=NAVY); lf.pack(side='right', padx=16)
        tk.Label(lf, text=self.t('lang_ui'), bg=NAVY, fg='#C9D7E6').pack(side='left', padx=(0, 6))
        for code, lab in (('ru', 'RU'), ('kz', 'ҚАЗ')):
            on = self.lang.get() == code
            tk.Button(lf, text=lab, relief='flat', bd=0, padx=10, pady=3, cursor='hand2',
                      bg='white' if on else NAVY2, fg=NAVY if on else 'white',
                      activebackground='white', command=lambda c=code: self.set_lang(c)).pack(side='left', padx=2)

        body = tk.Frame(self, bg=BG); body.pack(fill='both', expand=True, padx=14, pady=14)
        left = ttk.Frame(body, style='Panel.TFrame', padding=16)
        left.pack(side='left', fill='y')
        right = tk.Frame(body, bg=BG); right.pack(side='left', fill='both', expand=True, padx=(14, 0))
        self.build_left(left)
        self.build_right(right)
        if self.result:
            self.show_result()
        for line in self.log_lines:
            self.log_text.insert('end', line + '\n')
        self.log_text.see('end')

    def section(self, parent, key, top=0):
        ttk.Label(parent, text=self.t(key), style='Sec.TLabel').pack(anchor='w', pady=(top, 6))

    def build_left(self, p):
        self.section(p, 's_data')
        for val, key in (('data', 'm_data'), ('demo', 'm_demo')):
            ttk.Radiobutton(p, text=self.t(key), value=val, variable=self.mode, command=self.sync_mode).pack(anchor='w', pady=1)
        self.path_row = ttk.Frame(p, style='Panel.TFrame'); self.path_row.pack(fill='x', pady=(6, 0))
        self.path_entry = ttk.Entry(self.path_row, width=30)
        self.path_entry.pack(side='left', fill='x', expand=True)
        self.browse_btn = ttk.Button(self.path_row, text=self.t('browse'), command=self.browse_src)
        self.browse_btn.pack(side='left', padx=(6, 0))
        self.dl_btn = ttk.Button(p, text=self.t('download'), command=self.download)
        self.dl_btn.pack(fill='x', pady=(6, 0))

        self.section(p, 's_params', 16)
        grid = ttk.Frame(p, style='Panel.TFrame'); grid.pack(fill='x')
        self.param_entries = []
        for i, (k, lab, _, _) in enumerate(PARAMS):
            l = ttk.Label(grid, text=self.t(lab), style='Panel.TLabel')
            l.grid(row=i, column=0, sticky='w', pady=2)
            e = ttk.Entry(grid, textvariable=self.pv[k], width=9, justify='right')
            e.grid(row=i, column=1, sticky='e', pady=2, padx=(10, 0))
            self.param_entries.append(e)
            Tip(e, lambda k=k: self.t('tips')[TIPKEY[k]]); Tip(l, lambda k=k: self.t('tips')[TIPKEY[k]])
        grid.columnconfigure(0, weight=1)
        ttk.Label(p, text=self.t('hint'), style='Muted.TLabel', font=(self.f_ui[0], 8)).pack(anchor='w', pady=(2, 0))

        self.section(p, 's_out', 16)
        r = ttk.Frame(p, style='Panel.TFrame'); r.pack(fill='x')
        ttk.Label(r, text=self.t('p_lang'), style='Panel.TLabel').pack(side='left')
        ttk.Combobox(r, textvariable=self.rep_lang, values=['ru', 'kz'], width=5, state='readonly').pack(side='right')
        r2 = ttk.Frame(p, style='Panel.TFrame'); r2.pack(fill='x', pady=(6, 0))
        ttk.Entry(r2, textvariable=self.out_path, width=30).pack(side='left', fill='x', expand=True)
        ttk.Button(r2, text=self.t('browse'), command=self.browse_out).pack(side='left', padx=(6, 0))

        self.run_btn = ttk.Button(p, text=self.t('run'), style='Run.TButton', command=self.run)
        self.run_btn.pack(fill='x', pady=(20, 8))
        self.pbar = ttk.Progressbar(p, mode='indeterminate')
        self.pbar.pack(fill='x')
        self.status = ttk.Label(p, text=self.t('ready'), style='Muted.TLabel', wraplength=300)
        self.status.pack(anchor='w', pady=(6, 0))
        self.open_btn = ttk.Button(p, text=self.t('open_out'), command=self.open_out)
        self.open_btn.pack(fill='x', side='bottom')
        self.sync_mode()
        if self.busy:
            self.lock(True)

    def build_right(self, p):
        self.nb = ttk.Notebook(p); self.nb.pack(fill='both', expand=True)
        # итоги
        self.tab_sum = ttk.Frame(self.nb, style='Panel.TFrame', padding=16)
        self.nb.add(self.tab_sum, text=self.t('t_sum'))
        self.cards = ttk.Frame(self.tab_sum, style='Panel.TFrame'); self.cards.pack(fill='x')
        self.verdict = tk.Label(self.tab_sum, text=self.t('empty'), bg=PANEL, fg=MUTED, font=self.f_b, anchor='w')
        self.verdict.pack(fill='x', pady=(12, 8))
        self.sum_text = tk.Text(self.tab_sum, font=self.f_mono, bg='#FAFBFC', fg=INK, relief='flat', bd=0,
                                highlightthickness=1, highlightbackground=LINE, wrap='none', padx=10, pady=8)
        self.sum_text.pack(fill='both', expand=True)
        # графики
        self.tab_ch = ttk.Frame(self.nb, style='Panel.TFrame', padding=10)
        self.nb.add(self.tab_ch, text=self.t('t_charts'))
        top = ttk.Frame(self.tab_ch, style='Panel.TFrame'); top.pack(fill='x')
        ttk.Label(top, text=self.t('chart'), style='Panel.TLabel').pack(side='left')
        self.chart_cb = ttk.Combobox(top, textvariable=self.chart, state='readonly', width=34)
        self.chart_cb.pack(side='left', padx=8)
        self.chart_cb.bind('<<ComboboxSelected>>', lambda e: self.draw_chart())
        self.chart_area = ttk.Frame(self.tab_ch, style='Panel.TFrame'); self.chart_area.pack(fill='both', expand=True, pady=(8, 0))
        # блоки
        self.tab_bl = ttk.Frame(self.nb, style='Panel.TFrame', padding=10)
        self.nb.add(self.tab_bl, text=self.t('t_blocks'))
        self.tree = self.make_tree(self.tab_bl, ['block', 'device', 'method', 'TP', 'FP', 'FN', 'TN', 'precision',
                                                 'recall', 'F1', 'AUC', 'F1_meanstd'])
        # данные и ресурсы
        self.tab_dt = ttk.Frame(self.nb, style='Panel.TFrame', padding=10)
        self.nb.add(self.tab_dt, text=self.t('t_data'))
        ttk.Label(self.tab_dt, text=self.t('split'), style='Sec.TLabel').pack(anchor='w')
        self.tree_split = self.make_tree(self.tab_dt, ['device', 'benign', 'attacks', 'train', 'fit', 'tune', 'test', 'blocks'],
                                         height=6, expand=False)
        ttk.Label(self.tab_dt, text=self.t('resources'), style='Sec.TLabel').pack(anchor='w', pady=(14, 0))
        self.tree_res = self.make_tree(self.tab_dt, ['method', 'device', 'fit_s', 'mem_mb', 'size_mb'], height=10)
        # журнал
        self.tab_log = ttk.Frame(self.nb, style='Panel.TFrame', padding=10)
        self.nb.add(self.tab_log, text=self.t('t_log'))
        self.log_text = tk.Text(self.tab_log, font=self.f_mono, bg='#FAFBFC', relief='flat', highlightthickness=1,
                                highlightbackground=LINE, padx=10, pady=8)
        self.log_text.pack(fill='both', expand=True)

    def make_tree(self, parent, cols, height=18, expand=True):
        fr = ttk.Frame(parent, style='Panel.TFrame'); fr.pack(fill='both', expand=expand, pady=(6, 0))
        names = self.t('cols')
        tv = ttk.Treeview(fr, columns=cols, show='headings', height=height)
        for c in cols:
            tv.heading(c, text=names.get(c, c))
            W = dict(block=45, device=150, method=50, TP=50, FP=45, FN=45, TN=50)
            tv.column(c, width=W.get(c, 78), minwidth=40, stretch=True, anchor='w' if c in ('device', 'method') else 'e')
        sb = ttk.Scrollbar(fr, orient='vertical', command=tv.yview); tv.configure(yscrollcommand=sb.set)
        tv.pack(side='left', fill='both', expand=True); sb.pack(side='left', fill='y')
        tv.tag_configure('if', background='#FFFFFF'); tv.tag_configure('svm', background='#F1F4F8')
        tv.tag_configure('win', foreground=GOOD); tv.tag_configure('lose', foreground=BAD)
        return tv

    # ---------------------------------------------------------- действия
    def set_lang(self, code):
        self.lang.set(code); self.rep_lang.set(code); self.build()

    def sync_mode(self):
        m = self.mode.get()
        var = self.data_path
        self.path_entry.configure(textvariable=var, state='normal' if m != 'demo' else 'disabled')
        self.browse_btn.configure(state='normal' if m != 'demo' else 'disabled')

    def browse_src(self):
        if self.mode.get() == 'data':
            p = filedialog.askdirectory(initialdir=self.data_path.get() or HERE)
            if p:
                self.data_path.set(p)
        else:
            p = filedialog.askopenfilename(filetypes=[('CSV', '*.csv')], initialdir=os.path.join(HERE, 'data'))
            if p:
                self.table_path.set(p)

    def browse_out(self):
        p = filedialog.askdirectory(initialdir=self.out_path.get() or HERE)
        if p:
            self.out_path.set(p)

    def open_out(self):
        p = self.out_path.get()
        os.makedirs(p, exist_ok=True)
        if sys.platform.startswith('win'):
            os.startfile(p)
        elif sys.platform == 'darwin':
            subprocess.Popen(['open', p])
        else:
            subprocess.Popen(['xdg-open', p])

    def log(self, msg):
        self.q.put(('log', msg))

    def lock(self, on):
        self.busy = on
        st = 'disabled' if on else 'normal'
        self.run_btn.configure(state=st); self.dl_btn.configure(state=st)
        if on:
            self.pbar.configure(mode='indeterminate'); self.pbar.start(12)
        else:
            self.pbar.stop(); self.pbar.configure(mode='determinate', value=0)

    def params(self):
        vals = {}
        for k, lab, _, typ in PARAMS:
            try:
                vals[k] = typ(self.pv[k].get().replace(',', '.'))
            except ValueError:
                raise ValueError(self.t('bad_param') + self.t(lab))
            if vals[k] <= 0:
                raise ValueError(self.t('bad_param') + self.t(lab))
        return SimpleNamespace(**vals, lang=self.rep_lang.get(), out=self.out_path.get())

    def run(self):
        try:
            args = self.params()
        except ValueError as e:
            messagebox.showwarning(self.t('error'), str(e)); return
        mode = self.mode.get()
        src = self.data_path.get() if mode == 'data' else (self.table_path.get() if mode == 'table' else None)
        if mode == 'data' and not os.path.isdir(src or ''):
            messagebox.showwarning(self.t('error'), self.t('need_path')); return
        if mode == 'table' and not os.path.isfile(src or ''):
            messagebox.showwarning(self.t('error'), self.t('need_table')); return
        self.lock(True); self.status.configure(text=self.t('running'))
        self.nb.select(self.tab_log)

        def work():
            try:
                r = core.run_pipeline(mode, src, args, log=self.log)
                self.q.put(('done', r))
            except Exception as e:  # noqa: BLE001
                self.q.put(('error', f'{e}\n\n{traceback.format_exc(limit=2)}'))
        threading.Thread(target=work, daemon=True).start()

    def download(self):
        dest = filedialog.askdirectory(title=self.t('dl_q'), initialdir=HERE, mustexist=False)
        if not dest:
            return
        dest = os.path.join(dest, 'nbaiot_data') if os.path.basename(dest) != 'nbaiot_data' else dest
        self.lock(True); self.pbar.stop(); self.pbar.configure(mode='determinate', maximum=100, value=0)
        self.nb.select(self.tab_log)

        def work():
            try:
                os.makedirs(dest, exist_ok=True)
                for i, dev in enumerate(dl.PROJECT):
                    arc = os.path.join(dest, dev + '.tar.gz')
                    if not os.path.exists(arc):
                        self.log(f'↓ {dev} …')

                        def hook(n, bs, total, i=i):
                            if total > 0:
                                self.q.put(('prog', (i + min(1.0, n * bs / total)) * 100 / len(dl.PROJECT)))
                        urllib.request.urlretrieve(dl.BASE + dev + '.tar.gz', arc + '.part', hook)
                        os.replace(arc + '.part', arc)
                    self.log(f'  распаковка / ашу: {dev}')
                    with tarfile.open(arc) as t:
                        t.extractall(dest)
                    n = sum(1 for _ in open(os.path.join(dest, dev, 'benign_traffic.csv'), 'rb')) - 1
                    exp = dl.EXPECTED_BENIGN[dev]
                    self.log(f'  {dev}: {n} ' + (f'✓ {self.t("dl_check")}' if n == exp else f'✗ {self.t("dl_bad")} {exp}'))
                    self.q.put(('prog', (i + 1) * 100 / len(dl.PROJECT)))
                self.q.put(('dl_done', dest))
            except Exception as e:  # noqa: BLE001
                self.q.put(('error', str(e)))
        threading.Thread(target=work, daemon=True).start()

    def poll(self):
        try:
            while True:
                kind, val = self.q.get_nowait()
                if kind == 'log':
                    self.log_lines.append(val); self.log_text.insert('end', val + '\n'); self.log_text.see('end')
                    self.status.configure(text=val[:80])
                elif kind == 'prog':
                    self.pbar.configure(value=val)
                elif kind == 'dl_done':
                    self.lock(False); self.data_path.set(val); self.mode.set('data'); self.sync_mode()
                    self.status.configure(text=self.t('dl_done'))
                    messagebox.showinfo(self.t('done'), self.t('dl_done'))
                elif kind == 'done':
                    self.lock(False); self.result = val
                    self.status.configure(text=f"{self.t('done')}: {val['out']}")
                    self.show_result(); self.nb.select(self.tab_sum)
                elif kind == 'error':
                    self.lock(False); self.status.configure(text=self.t('error'))
                    self.log_lines.append('ОШИБКА / ҚАТЕ: ' + val); self.log_text.insert('end', 'ОШИБКА / ҚАТЕ: ' + val + '\n')
                    messagebox.showerror(self.t('error'), val.split('\n')[0])
        except queue.Empty:
            pass
        self.after(100, self.poll)

    # ---------------------------------------------------------- показ результатов
    def card(self, parent, col, row, title, value, sub, color=INK):
        c = tk.Frame(parent, bg=PANEL, highlightthickness=1, highlightbackground=LINE)
        c.grid(row=row, column=col, sticky='nsew', padx=(0 if col == 0 else 10, 0), pady=(0 if row == 0 else 10, 0))
        tk.Label(c, text=title, bg=PANEL, fg=MUTED, anchor='w').pack(fill='x', padx=14, pady=(10, 0))
        tk.Label(c, text=value, bg=PANEL, fg=color, font=self.f_kpi, anchor='w').pack(fill='x', padx=14)
        tk.Label(c, text=sub, bg=PANEL, fg=MUTED, anchor='w').pack(fill='x', padx=14, pady=(0, 10))

    def show_result(self):
        r, f = self.result, core.fmt
        for w in self.cards.winfo_children():
            w.destroy()
        for i in range(4):
            self.cards.columnconfigure(i, weight=1, uniform='c')
        T = r['tests']['F1']
        win_if = T['mean_if'] > T['mean_svm']
        self.card(self.cards, 0, 0, self.t('k_f1if'), f(T['mean_if']) + '%', self.t('mean20'), INK)
        self.card(self.cards, 1, 0, self.t('k_f1svm'), f(T['mean_svm']) + '%', self.t('mean20'), INK)
        self.card(self.cards, 2, 0, self.t('k_wins'), f"{T['pos']} : {T['neg']}", f"n = {T['n']}", INK)
        sig = T['p'] < 0.05
        self.card(self.cards, 3, 0, self.t('k_p'), 'p ' + core.fmt_p(T['p']).replace('0,0001', '0,001') if T['p'] < 0.001 else 'p ' + core.fmt_p(T['p']),
                  self.t('sig') if sig else self.t('nsig'), GOOD if sig else WARN)
        if 'AUC' in r['tests']:
            A, M = r['tests']['AUC'], r['tests']['F1_meanstd']
            self.card(self.cards, 0, 1, self.t('k_aucif'), f(A['mean_if']) + '%', self.t('mean20'))
            self.card(self.cards, 1, 1, self.t('k_aucsvm'), f(A['mean_svm']) + '%', self.t('mean20'))
            self.card(self.cards, 2, 1, self.t('k_fms'), f"{f(M['mean_if'], 0)} / {f(M['mean_svm'], 0)}", 'IF / SVM, %')
        self.card(self.cards, 3 if 'AUC' in r['tests'] else 0, 1, self.t('k_diff'),
                  ('+' if T['diff'] > 0 else '') + f(T['diff'], 1) + (' п.п.' if self.lang.get() == 'ru' else ' п.т.'), r['note'], GOOD if win_if else BAD)
        if not sig:
            v, col = self.t('equal'), WARN
        else:
            v, col = (self.t('better_if'), GOOD) if win_if else (self.t('better_svm'), GOOD)
        self.verdict.configure(text=f"F1: {v}  ·  {r['note']}", fg=col)
        self.sum_text.delete('1.0', 'end'); self.sum_text.insert('1.0', r['text'])
        # таблицы
        df = r['df']
        self.tree.delete(*self.tree.get_children())
        w = df.pivot(index='block', columns='method', values='F1')
        for _, row in df.iterrows():
            other = 'SVM' if row['method'] == 'IF' else 'IF'
            o = w.loc[row['block'], other]
            tag = 'win' if row['F1'] > o else ('lose' if row['F1'] < o else 'tie')
            vals = [int(row['block']), row['device'], row['method'], int(row['TP']), int(row['FP']), int(row['FN']),
                    int(row['TN'])] + [('' if c not in row or row[c] != row[c] else f(row[c])) for c in
                                       ('precision', 'recall', 'F1', 'AUC', 'F1_meanstd')]
            self.tree.insert('', 'end', values=vals, tags=('if' if row['method'] == 'IF' else 'svm',
                                                          tag))
        for tv in (self.tree_split, self.tree_res):
            tv.delete(*tv.get_children())
        if r['info'] is not None:
            for _, row in r['info'].iterrows():
                self.tree_split.insert('', 'end', values=list(row))
            res = os.path.join(r['out'], 'resources.csv')
            if os.path.exists(res):
                import pandas as pd
                for _, row in pd.read_csv(res).iterrows():
                    self.tree_res.insert('', 'end', values=[row['method'], row['device'], f(row['fit_s'], 3),
                                                            f(row['mem_mb'], 2), f(row['size_mb'], 3)])
        else:
            self.tree_split.insert('', 'end', values=[self.t('no_res')] + [''] * 7)
        # графики
        opts = [self.t('c_f1'), self.t('c_diff')]
        if 'AUC' in df:
            opts.append(self.t('c_auc'))
        if df['device'].nunique() > 1:
            opts.append(self.t('c_dev'))
        self.chart_cb.configure(values=opts)
        if self.chart.get() not in opts:
            self.chart.set(opts[0])
        self.draw_chart()

    def draw_chart(self):
        if not self.result:
            return
        for w in self.chart_area.winfo_children():
            w.destroy()
        r, L, c = self.result, self.result['L'], self.chart.get()
        if c == self.t('c_diff'):
            fig = core.fig_diff(r['d'], L, r['note'])
        elif c == self.t('c_dev'):
            fig = core.fig_devices(r['df'], L, r['note'])
        elif c == self.t('c_auc'):
            fig = core.fig_f1(r['df'], L, r['note'], col='AUC', title='ROC-AUC')
        else:
            fig = core.fig_f1(r['df'], L, r['note'])
        canvas = FigureCanvasTkAgg(fig, master=self.chart_area)
        bar = NavigationToolbar2Tk(canvas, self.chart_area, pack_toolbar=False)
        bar.update(); bar.pack(side='bottom', fill='x')
        canvas.get_tk_widget().pack(fill='both', expand=True)
        canvas.draw()


if __name__ == '__main__':
    if sys.platform.startswith('win'):
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa: BLE001
            pass
    a = App()
    if sys.platform.startswith('win'):
        a.state('zoomed')
    a.mainloop()
