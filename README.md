# Autonomous Cloud Security Misconfiguration Detection and Remediation System

## Overview

An AI-powered cloud security platform that scans AWS cloud resources, detects security misconfigurations, predicts risk severity using Machine Learning, performs automated remediation, records audit logs, and provides a modern security dashboard.

## Features

- AWS security scanning
  - S3
  - IAM
  - EC2
  - Security Groups
- Machine Learning-based risk assessment
- Automated remediation
  - S3 public access blocking
  - IAM access-key deactivation
  - Security Group internet-access rule revocation
- JWT-based authentication
- Role-aware audit log access
- AWS scan audit logging
- Interactive security analytics charts
  - Live dashboard auto-refresh every 10 seconds
  - Risk severity distribution from real AWS scans
  - Findings by AWS resource type
  - Audit activity trend
  - Remediation and scan status breakdown
- React-based security dashboard
- FastAPI REST APIs
- PostgreSQL database support

## Technology Stack

### Frontend
- React.js
- Vite
- Recharts

### Backend
- FastAPI
- Python
- SQLAlchemy

### Database
- PostgreSQL

### Machine Learning
- Scikit-Learn
- Random Forest

### Cloud
- AWS
- Boto3

## Project Status

Development complete for the current feature scope.

Further production hardening and deployment configuration may be required before public deployment.
