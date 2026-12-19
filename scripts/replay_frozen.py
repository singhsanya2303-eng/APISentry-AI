"""Replay the pinned research split and quantify exact training overlap. No raw output."""
import json
import sys
import zipfile
from collections import Counter
from pathlib import Path
import check_frozen as frozen


def summarize(pairs):
    counts = Counter(("T" if gold == predicted else "F") + ("P" if predicted else "N")
                     for gold, predicted in pairs)
    tp, fp, fn = counts["TP"], counts["FP"], counts["FN"]

    def ratio(n, d):
        return round(n/d, 6) if d else None

    return dict(samples=sum(counts.values()), tp=tp, fp=fp, fn=fn, tn=counts["TN"],
                precision=ratio(tp,tp+fp), recall=ratio(tp,tp+fn),
                f1=ratio(2*tp,2*tp+fp+fn))


def replay(root):
    folder = root / "research/models/http_payload_classifier/v1"
    dataset = root / "research/datasets/raw/HttpParamsDataset-master.zip"
    hashes = frozen.expected_hashes()
    if len(hashes) != 6 or "model_bundle.joblib" not in hashes:
        raise ValueError("Incomplete artifact manifest")
    for name, digest in hashes.items():
        frozen.verify_file(folder / name, digest)
    frozen.verify_file(dataset, frozen.DATASET_HASH)
    sys.path.insert(0, str(frozen.ROOT))
    from research.scripts.train_http_payload_classifier import (
        _load_rows, TRAIN_MEMBER, TEST_MEMBER, CORRUPT_RE)
    from research.scripts.predict_http_payload import load_bundle
    model = load_bundle(folder)
    if (model["dataset_sha256"] != frozen.DATASET_HASH or
            model["selected_model_name"] != "tfidf_char_svm" or model["feature_mode"] != "text"):
        raise ValueError("Unsupported research snapshot")
    with zipfile.ZipFile(dataset) as archive:
        def clean(member):
            return [r for r in _load_rows(archive,member) if not CORRUPT_RE.search(r["payload"])]
        known = {r["payload"] for r in clean(TRAIN_MEMBER)}
        test = clean(TEST_MEMBER)
    if len(test) != 10354 or any(r["label"] not in ("norm","anom") for r in test):
        raise ValueError("Unexpected test split")
    texts = [r["payload"] for r in test]
    scores = model["model"].decision_function(model["vectorizer"].transform(texts))
    outcomes = [(r["label"]=="anom", bool(score>=0))
                for r,score in zip(test,scores,strict=True)]
    seen = set()
    unique = []
    for text, pair in zip(texts,outcomes):
        if text not in known and text not in seen:
            unique.append(pair)
        seen.add(text)
    return dict(scope="research test split only", test=summarize(outcomes),
                train_overlap_rows=sum(t in known for t in texts),
                repeated_test_rows=len(texts)-len(seen),
                first_occurrence_unseen=summarize(unique),independent_validation=False)


if __name__ == "__main__":
    print(json.dumps(replay(Path(sys.argv[1]) if len(sys.argv)>1 else frozen.ROOT),indent=2))
