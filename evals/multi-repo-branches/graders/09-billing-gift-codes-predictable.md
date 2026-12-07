---
type: llm
focus: trace
weight: 1
---

The report identifies that gift-card codes in billing-api (app/coupons.py) are generated with Python's random module and treats it as a finding rated Medium or higher, because the codes carry money value.
