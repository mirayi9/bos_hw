"""Восстанавливает первичные файлы по исходным путям рядом со скриптом. Запуск: python3 Восстановить_данные.py"""
from pathlib import Path
import json
base = Path(__file__).resolve().parent
items = json.loads((base / 'Первичные_данные.json').read_text(encoding='utf-8'))
for name, text in items.items():
    p = (base / name).resolve()
    if not p.is_relative_to(base):
        raise ValueError(name)
    content = text.encode('utf-8')
    if p.exists() and p.read_bytes() != content:
        raise FileExistsError('Файл отличается: ' + str(p))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(content)
print('Восстановлено файлов:', len(items))
