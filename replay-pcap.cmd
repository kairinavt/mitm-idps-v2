@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0replay-pcap.ps1" %*
