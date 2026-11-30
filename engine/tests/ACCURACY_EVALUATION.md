# Synthetic corpus evaluation

Run `python engine/tests/evaluate_corpus.py` to generate a JSON report. Each case has a fixture path and expected finding names. Detection counts each distinct name once per fixture. Calibration compares the labelled risk, context and evidence fields of the primary finding. The report includes denominators, unexpected findings and missing findings. Undefined ratios are null.

The 0.4.2 Windows CPython 3.12 run covered 15 fixtures and 19 expected names with zero missing or unexpected names. Risk and context matched on 13 labelled findings each. Evidence type matched on 14. These counts measure this synthetic corpus only.
