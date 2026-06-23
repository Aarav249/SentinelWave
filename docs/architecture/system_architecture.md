# SentinelWave System Architecture

## Overview

SentinelWave is a Flask based Wireless Security Platform designed for network discovery, service identification, security monitoring, and security report generation.

## Architecture Flow

User
↓
Flask Web Application
↓
Authentication Layer
↓
Network Discovery & Nmap Services
↓
SQLite Database
↓
Dashboard, Reports, Alerts, Audit Logs

## Components

### Frontend

* HTML
* CSS
* JavaScript
* Jinja2 Templates

Provides user interaction, dashboard visualization, scan management, and report access.

### Backend

* Python
* Flask

Handles authentication, scan execution, database operations, report generation, and administrative controls.

### Network Discovery Service

Uses Nmap host discovery to identify active devices within a specified network range.

### Nmap Scanning Service

Supports:

* Fast Scan
* Service Detection Scan
* Full Port Scan

### Database Layer

SQLite database used to store:

* Users
* Alerts
* Audit Logs
* Scan History
* Scan Results

### Reporting Engine

Uses ReportLab to generate downloadable PDF security reports from historical scan data.

## Security Features

* User Authentication
* Session Management
* Role Based Access Control
* Audit Logging
* Historical Scan Tracking
* PDF Security Reports

## Data Flow

Host Discovery
↓
Target Selection
↓
Nmap Scan
↓
Scan History Storage
↓
Alert Generation
↓
Report Generation
