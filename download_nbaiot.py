"""Скачивает набор N-BaIoT для выбранных устройств.

Официальный источник: UCI Machine Learning Repository, https://archive.ics.uci.edu/dataset/442
(DOI 10.24432/C5RC8J). Там атаки упакованы в .rar, поэтому для удобства скрипт берёт ту же копию
набора, разложенную по устройствам в .tar.gz (GitHub-релиз manganjokean/computer-security-project, nbaiot-data).
Проверка подлинности: 115 признаков в каждом файле и число строк нормального трафика
(Danmini 49 548, Ecobee 13 113, Ennio 39 100, Samsung 52 150) совпадают с оригиналом.

Запуск:  python download_nbaiot.py            — 4 устройства, использованные в проекте
         python download_nbaiot.py --all      — все 9 устройств (~1,8 ГБ архивов, ~7,6 ГБ CSV)
"""
import argparse
import os
import tarfile
import urllib.request

BASE = 'https://github.com/manganjokean/computer-security-project/releases/download/nbaiot-data/'
PROJECT = ['Danmini_Doorbell', 'Ecobee_Thermostat', 'Ennio_Doorbell', 'Samsung_SNH_1011_N_Webcam']
ALL = PROJECT + ['Philips_B120N10_Baby_Monitor', 'Provision_PT_737E_Security_Camera', 'Provision_PT_838_Security_Camera',
                 'SimpleHome_XCS7_1002_WHT_Security_Camera', 'SimpleHome_XCS7_1003_WHT_Security_Camera']
EXPECTED_BENIGN = {'Danmini_Doorbell': 49548, 'Ecobee_Thermostat': 13113, 'Ennio_Doorbell': 39100,
                   'Samsung_SNH_1011_N_Webcam': 52150}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--all', action='store_true')
    ap.add_argument('--out', default='nbaiot_data')
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    for dev in (ALL if args.all else PROJECT):
        arc = os.path.join(args.out, dev + '.tar.gz')
        if not os.path.exists(arc):
            print('Скачиваю', dev, '...')
            urllib.request.urlretrieve(BASE + dev + '.tar.gz', arc)
        with tarfile.open(arc) as t:
            t.extractall(args.out)
        benign = os.path.join(args.out, dev, 'benign_traffic.csv')
        n = sum(1 for _ in open(benign, 'rb')) - 1
        exp = EXPECTED_BENIGN.get(dev)
        mark = '' if exp is None else ('  ✓ совпадает с оригиналом' if n == exp else f'  ✗ ожидалось {exp}')
        print(f'{dev}: нормальных записей {n}{mark}')
    print('Готово. Запуск эксперимента: python main.py --data', args.out)


if __name__ == '__main__':
    main()
