# Sentinel AI — Project Requirements

## 1. Project Overview

Sentinel AI is an AI-powered security investigation platform designed to analyse suspicious emails, URLs, and security alerts. It combines machine learning, Large Language Models (LLMs), and Retrieval-Augmented Generation (RAG) to help security analysts investigate potential threats and generate evidence-backed incident reports.

## 2. Problem Statement

Security analysts often receive large volumes of suspicious emails, URLs, and security alerts. Manually investigating every alert is time-consuming and can delay threat identification.

Sentinel AI aims to assist analysts by automating initial analysis, identifying potential threats, retrieving relevant security knowledge, and presenting investigation findings in a structured format.

## 3. Project Objectives

- Classify suspicious inputs using machine learning.
- Analyse security events using an LLM.
- Retrieve relevant threat intelligence using RAG.
- Generate structured, evidence-backed incident reports.
- Maintain investigation history and audit logs.
- Support human-approved response workflows.

## 4. System Inputs

- Suspicious email text.
- URLs submitted for analysis.
- Security alerts and event descriptions.
- Relevant threat intelligence documents.

## 5. System Outputs

- Threat classification.
- Risk score and confidence level.
- Explanation of suspicious indicators.
- Relevant supporting evidence.
- Structured incident investigation report.
- Recommended response actions.

## 6. Core Modules

1. Data ingestion and preprocessing.
2. Machine learning threat classifier.
3. LLM-based investigation engine.
4. RAG-based security knowledge retrieval.
5. Investigation workflow orchestration.
6. Incident database and audit logging.
7. Analyst dashboard.
8. Human-approved automation.

## 7. Technology Stack

- Python 3.11
- FastAPI
- Scikit-learn
- Hugging Face Transformers
- Groq API
- Sentence Transformers
- FAISS
- LangChain
- LangGraph
- PostgreSQL
- React and Vite
- n8n
- Docker
- Pytest

## 8. Safety and Security Requirements

- Never execute suspicious attachments.
- Never directly visit suspicious URLs during initial analysis.
- Never automatically block, delete, or modify user resources.
- Require human approval before consequential response actions.
- Clearly communicate uncertainty in model predictions.
- Maintain logs of investigations and approved actions.

## 9. Success Criteria

- A working threat classification model with measured evaluation results.
- A functional API for submitting and retrieving investigations.
- An operational RAG pipeline with source references.
- Structured investigation reports.
- A working dashboard.
- Human-approved automation workflow.
- Automated tests and documented system limitations.

## 10. Project Scope

Sentinel AI is an analyst-assistance platform and not a replacement for a professional Security Operations Centre (SOC). Its predictions and recommendations must be reviewed by a human analyst.