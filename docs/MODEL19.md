# Model scope and verification

Run scripts/check_frozen.py before private regression or deserializing a supplied model. The regression entry point does this automatically. Trusted inputs must come from the authorized private archive. A matching checksum verifies bytes against the reviewed snapshot, not who trained them. Source-only CI explicitly omits the absent HTTP bundle.

- HTTP parameter classifier. The six digests come from the frozen phase 3 tests. The original Morzeux/HttpParamsDataset archive must match the pinned SHA-256 and model metadata. The supplied evaluation reports F1 0.99847 on 10,354 test samples for tfidf_char_svm. The length-only baseline already reports 0.91697. These are historical dataset metrics. They are not independent production accuracy estimates. The model stays research-only.
- Token usage. The tracked checkpoint is pinned to the reviewed repository bytes. There is no verified training dataset lineage or independent validation here. Exclude from supported production decisions.
- Other learned scores. No independently validated artifacts or operating thresholds were supplied for production acceptance. Keep them advisory and optional. Do not infer approval to block traffic from any model response.

Private artifacts, raw datasets and keys stay outside the distribution. This gate covers release verification only. Treat the model directory as trusted local storage and never load third-party checkpoints.
