# Sentinel AI

Sentinel AI is a local analyst workspace for investigating suspicious emails, URL text, and security alerts. It extracts indicators, attaches matching guidance, records an analyst's decision, and keeps reports in SQLite. It can also score email text with the locally trained baseline.

## Run locally

Use Python 3.11 and Node 24. From the repository root in PowerShell:

```powershell
py -3.11 -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
npm --prefix frontend ci
npm --prefix frontend run build
.venv/Scripts/python.exe -m uvicorn backend.app.main:app
```

Open [the dashboard](http://127.0.0.1:8000/dashboard/) or [the API documentation](http://127.0.0.1:8000/docs). Keep the service local. It currently assumes a single trusted operator and has no account authentication. Set `SENTINEL_DB_PATH` to choose a different report database.

## Investigation workflow

1. Submit email, URL text, or an alert from the dashboard or through `POST /analyze`.
2. LangGraph runs baseline scoring and evidence extraction, then routes evidence-bearing submissions through the optional hosted assessment. Review the quoted evidence, guidance, and suggested next step. URL inspection uses only the supplied text. Reports retain excerpts and review notes, so use redacted data when investigating sensitive content.
3. Approve or reject the finding with a review note. The decision and timestamp become part of the report. Retrying an identical decision returns the existing record.
4. Reopen reports from dashboard history or through `GET /investigations/{id}`.

The API provides `GET /investigations?limit=25&offset=0` for browsing and `POST /investigations/{id}/review` for recording decisions. Approval records the finding in the local database.

## Optional integrations

Set `SENTINEL_GROQ_API_KEY` and `SENTINEL_GROQ_MODEL` to enable a hosted hypothesis in the report. The request contains predefined indicator names and local guidance. The service accepts hypotheses with supporting indicator references and falls back to the local report when the hosted assessment is unavailable. Use a model that supports [Groq JSON Object Mode](https://console.groq.com/docs/structured-outputs).

Set `SENTINEL_AUTOMATION_TOKEN` to enable `GET /automation/approved` for n8n or another automation worker. Configure an HTTP Request step with an `Authorization: Bearer <token>` credential and start with `after=0`. The feed returns approved findings in sequence order with minimal routing metadata. Use the investigation ID as the downstream idempotency key and advance `after` to the processed sequence only after the downstream action succeeds. Configure the destination and action in n8n before activating the workflow.

## Verify

```powershell
.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
npm --prefix frontend run build
.venv/Scripts/python.exe -m unittest discover -s backend/tests -v
```

## Model and label quality

The optional model loads from `ml/artifacts/phishing_classifier.joblib`. Use only a trusted artifact created by the training pipeline.

```powershell
.venv/Scripts/python.exe ml/training/train_baseline.py
.venv/Scripts/python.exe ml/evaluation/review_labels.py
```

The model requires `ml/data/cleaned_emails.csv` for training. The label audit requires the two manually reviewed CSVs in `ml/evaluation`. In the original random audit, 16 of 20 phishing-labeled examples were reviewed as spam. Sentinel displays the model output as a dataset-label score. Report risk is based on extracted indicators, with insufficient evidence reported as pending. A blinded 100-email holdout batch is ready for independent review.

Once the batch is labeled, run `.venv/Scripts/python.exe ml/evaluation/review_labels.py --evaluate ml/evaluation/holdout_review.csv` to compare baseline flags against the human-reviewed categories. The batch is balanced by original dataset label, so its aggregate average precision describes that sample.

See the [model evaluation record](docs/model-evaluation.md) for reproduced baseline results, audit counts, reviewer definitions, and the Week 2 split strategy.

## Container

```powershell
docker build -t sentinel-ai .
docker run --rm -p 127.0.0.1:8000:8000 -v sentinel-reports:/data sentinel-ai
```

For email scoring in the container, mount a directory containing the trusted model artifact at `/app/ml/artifacts` as read-only. Evidence extraction and reviews are available without it.

The current implementation uses local rules, a small guidance catalog, and SQLite. Embedding-based retrieval and PostgreSQL are targets in the broader [project requirements](docs/requirements.md).
