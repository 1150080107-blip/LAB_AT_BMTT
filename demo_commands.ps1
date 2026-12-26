# ============================================================
# DEMO COMMANDS - DT109
# Mo file nay trong PowerShell, copy tung lenh dan vao terminal
# Hoac chay ca file: .\.demo_commands.ps1
# ============================================================

# === CHUAN BI ===
cd C:\Users\admin\Downloads\1150080107_LeThiHoaiMy_BCTT\ATBMMT

# === MAN 1: Cau truc project ===
Get-ChildItem -Recurse -File | Where-Object { $_.FullName -notmatch '\\(\.venv|__pycache__|\.pytest_cache)\\' } | ForEach-Object { $_.FullName.Replace((Get-Location).Path + '\','') } | Sort-Object

# === MAN 2: Chay test ===
.\.venv\Scripts\python.exe -m pytest -v --tb=no -q

# Neu thay hoi xem test gia mao:
.\.venv\Scripts\python.exe -m pytest tests/test_tamper.py -v

# === MAN 3: Thuc nghiem ===
.\.venv\Scripts\python.exe -m experiments.run_all --scales 100 1000 --runs 1 --reset --no-files

# Xem ket qua:
Get-Content data\results\summary.json

# === MAN 4: Demo artifact ===
.\.venv\Scripts\python.exe demo.py

# === NEU THAY HOI THEM ===
# Chay 10000 ban ghi:
.\.venv\Scripts\python.exe -m experiments.run_all --scales 10000 --runs 1 --reset --no-files

# Xem do on dinh 3 lan:
Get-Content data\results\summary_stats.csv
