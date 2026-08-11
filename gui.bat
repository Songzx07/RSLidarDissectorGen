@echo off
rem RSLidar Dissector 生成器 - 图形界面启动 (Windows)
cd /d "%~dp0"
python gui.py
if errorlevel 1 pause
