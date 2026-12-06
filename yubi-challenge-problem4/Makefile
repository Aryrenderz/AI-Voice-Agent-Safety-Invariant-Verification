IMAGE ?= yubi-voiceaudit

.PHONY: run test local demo-audit

# One command: build the image, run the full pipeline (100k calls), reports land in ./out
run:
	docker build -t $(IMAGE) .
	docker run --rm -v "$(CURDIR)/out:/app/out" $(IMAGE)

# Run the automated suite inside the same pinned image
test:
	docker build -t $(IMAGE) .
	docker run --rm $(IMAGE) python -m pytest -q

# Same pipeline without Docker (Python >= 3.11; stdlib only)
local:
	PYTHONPATH=src python3 -m voiceaudit run --calls 100000 --out out

# Audit the bundled sample file (and score it against its labels)
demo-audit:
	PYTHONPATH=src python3 -m voiceaudit audit --input data/sample_calls.jsonl --labels data/sample_labels.json --out out_sample
