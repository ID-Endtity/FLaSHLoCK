@ECHO OFF
setlocal

if "%1" == "" goto help

python -m sphinx -M %1 source . %SPHINXOPTS% %O%
goto end

:help
python -m sphinx -M help source . %SPHINXOPTS% %O%

:end
endlocal
