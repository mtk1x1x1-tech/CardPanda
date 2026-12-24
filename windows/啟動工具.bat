@echo off
chcp 65001 >nul
title PCR532 IC Card Tool
cd /d "%~dp0"
python main.py
if errorlevel 1 pause
