@echo off
setlocal
pushd "%~dp0src" || exit /b 1
set "PYTHONPATH=%~dp0src"
python -X utf8 -m neu_ipgw %*
set "result=%errorlevel%"
popd
exit /b %result%
