@echo off
chcp 65001 >nul
REM Cortex Windows 一键启动（薄包装，实际逻辑在 start.py）
python "%~dp0start.py" %*
pause
