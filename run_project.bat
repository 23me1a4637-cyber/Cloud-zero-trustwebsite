@echo off
title Cloud Access Misconfiguration Detection - Zero-Trust Policy Enforcement
echo ==============================================================================
echo   Cloud Access Misconfiguration Detection via Zero-Trust Policy Enforcement
echo   Multi-Cloud Enterprise SaaS Deployment (AWS ^| Microsoft Azure ^| GCP)
echo   Enhanced via Cost-Aware Adaptive Security Policy Optimization
echo   Real-Time Telemetry: Prometheus (/metrics) ^& ELK Stack (/api/elk-logs)
echo ==============================================================================
echo.
echo [1/3] Checking and installing Python dependencies...
python -m pip install -r requirements.txt
echo.
echo [2/3] Launching web browser to Security Dashboard...
timeout /t 2 >nul
start http://127.0.0.1:5000
echo.
echo [3/3] Starting Zero-Trust Policy Server on http://127.0.0.1:5000 ...
echo (Press Ctrl+C to stop the server anytime)
echo.
python app.py
pause
