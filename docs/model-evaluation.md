# Email model evaluation

## Week 1 baseline

The preprocessing script loads the `train` partition of `zefang-liu/phishing-email-dataset`. It trims the text, drops missing and empty records, removes groups with conflicting labels, and keeps one copy of each remaining exact duplicate. The cleaned local snapshot has 17,521 records, including 10,978 labeled Safe Email and 6,543 labeled Phishing Email. The source revision was unpinned for this snapshot.

From the repository root, use Python 3.11 and run:

```powershell
.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
.venv/Scripts/python.exe ml/prepare_dataset.py
.venv/Scripts/python.exe ml/training/train_baseline.py
```

If a reviewed holdout CSV already exists, keep the exact cleaned snapshot it was exported from. Preprocessing replaces the cleaned CSV, and training replaces the model artifact. Preserve the snapshot and artifact as a pair outside Git when evaluating an existing review.

The baseline fits TF-IDF and logistic regression on 14,016 records and reserves 3,505 in a stratified random test split with seed 42. The stored model scored **97.97% accuracy against the original dataset labels**. With actual labels as rows and predictions as columns, the matrix was:

| Original label | Predicted Safe Email | Predicted Phishing Email |
| --- | ---: | ---: |
| Safe Email | 2,177 | 19 |
| Phishing Email | 52 | 1,257 |

## What the audit found

The earlier audit sampled 20 records per original label. The separate error review selected cases where the baseline disagreed with the dataset. An error-selected sample can illustrate failure modes but cannot estimate their frequency.

| Original label in the random audit | Legitimate | Spam | Phishing | Uncertain |
| --- | ---: | ---: | ---: | ---: |
| Safe Email | 20 | 0 | 0 | 0 |
| Phishing Email | 0 | 16 | 1 | 3 |

The original positive class mixes spam and phishing in this sample. Keep the classifier score as an advisory dataset-label score until evaluation against independently reviewed examples establishes its performance.

## Blinded review protocol

- **Legitimate:** ordinary correspondence or a genuine request supported by the available context.
- **Spam:** unsolicited or bulk content without clear evidence of deception intended to obtain sensitive information, money, or unauthorized access.
- **Phishing:** a deceptive request or lure with evidence of attempted credential theft, fraudulent payment, sensitive data collection, or unauthorized access.
- **Uncertain:** available content is insufficient or supports conflicting interpretations. Keep this category visible in reported counts.

Review the exported text without opening links or attachments. If two reviewers disagree, adjudicate using the available evidence and retain uncertain when the evidence stays ambiguous. Keep all email content and individual decisions local.

```powershell
.venv/Scripts/python.exe ml/evaluation/review_labels.py
.venv/Scripts/python.exe ml/evaluation/review_labels.py --export ml/evaluation/holdout_review.csv
.venv/Scripts/python.exe ml/evaluation/review_labels.py --evaluate ml/evaluation/holdout_review.csv
```

The commands expect the original audit CSVs to exist locally. Export creates a new file and protects existing reviews. The default batch contains 50 emails per original label from the baseline holdout. It excludes prior reviews and training overlap after whitespace normalization. Fill in `reviewed_category` while preserving the row IDs and email text.

Use the fixed 0.50 baseline threshold on this batch. The evaluator reports the spam-specific flag count, binary phishing precision, recall, F1, confusion matrix, average precision, and Brier score. Score metrics exclude uncertain judgments. Because sampling was balanced on the original labels, precision, average precision, and calibration summaries describe this batch. The sample design and possible similar templates limit broader claims.

## Week 2 evaluation design

Curate additional examples with documented provenance, acquisition dates where available, and reviewer decisions. Keep campaign or near-duplicate groups together within one partition. Fit vectorizers and classifiers using the training partition. Use validation examples to select the model, threshold, and any calibration method. Keep the final test partition frozen until those choices are made.

Compare the current baseline against the same test cases as candidate models. Give class support, per-category errors, and uncertainty alongside aggregate scores. Report the phishing flag rate on reviewed spam, since that is the failure the audit exposed. Retain only aggregate evaluation artifacts in Git.
