# Judge run log

| Family | Model | Date | Interface | Packets | Notes |
|---|---|---|---|---|---|
| claude | Claude Opus 5.5 (claude-opus-5-5) | 2026-11-19 | isolated agent instances; each read only its packet file and was told not to use other tools; no conversation context | J1_A1-A5, J1_B1, J2_A1, J2_B1, J4_A1, J4_B1; J2_C1 (Amendment 2, see below) | One run per packet, no re-runs. J1_B1 output came wrapped in a markdown code fence, which was removed; content unchanged. All three J1 product-mismatch controls answered "no action" (see Amendment 1). J2_C1 run on 2026-11-20 after Amendment 2 was committed, same procedure, one run, output saved unchanged. |
| gemini | Gemini "Hydrogen", reasoning setting "high" (English translation of the interface label; highest model offered in the browser), as reported by the authors | 2026-11-20 | browser; anonymous mode (no history, no memory); fresh chat per packet, packet pasted verbatim | all 11: J1_A1-A5, J1_B1, J2_A1, J2_B1, J2_C1, J4_A1, J4_B1 | One run per packet; no re-runs reported. All 11 outputs valid JSON with every item answered once. Uploaded by the authors to `packets/` and moved to `answers/` unchanged. |
| chatgpt | ChatGPT "6 Sol", reasoning setting "high" (English translation of the interface label; highest model offered in the browser), as reported by the authors | 2026-11-20 | browser; anonymous mode (no history, no memory); fresh chat per packet, packet pasted verbatim | all 11, as for gemini | One run per packet; no re-runs reported. All 11 outputs valid JSON with every item answered once. Uploaded by the authors to `packets/` and moved to `answers/` unchanged. |

How to run a packet: open a new chat, paste the complete content of
`packets/<packet>.md` without any further instruction, and save the model's
answer unchanged as `answers/<family>_<packet>.json` (e.g. `gemini_J1_A3.json`).
If the output is truncated or not valid JSON, re-run once in a new chat and
note it here.
