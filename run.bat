@echo off
REM 便捷入口(Windows)：把任意雷达协议表(xlsx/csv)或规范化 JSON 生成 Wireshark Lua dissector。
REM
REM 用法:
REM   run.bat <输入文件> [协议名] [附加参数...]
REM 示例:
REM   run.bat C:\proto\Helios.xlsx RS-Helios
REM   run.bat mytable.xlsx RS-Foo --llm off
REM
REM 默认使用 LLM 规范化(--llm force)，输出 <协议名>.lua 与 <协议名>.norm.json 到当前目录。

setlocal enabledelayedexpansion
set "DIR=%~dp0"

if "%~1"=="" (
    echo [错误] 请提供输入文件路径 ^(.xlsx/.csv/.json^)
    echo 用法: run.bat ^<输入文件^> [协议名] [附加参数...]
    exit /b 1
)

set "IN=%~1"
set "NAME=%~2"
if "%NAME%"=="" set "NAME=%~n1"

REM 收集第 3 个及之后的参数作为附加参数透传
set "EXTRA="
shift
shift
:collect
if "%~1"=="" goto run
set "EXTRA=!EXTRA! %1"
shift
goto collect

:run
python "%DIR%gen_lidar_lua.py" "%IN%" --name "%NAME%" -o ".\%NAME%.lua" --norm-out ".\%NAME%.norm.json" --llm force%EXTRA%
endlocal
