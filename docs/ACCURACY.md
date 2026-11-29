# What Blindspot detects, measured

Blindspot is a static pattern scanner. This page records what it catches, what it misses, and how to re-run the numbers.

## Results: 0.1.0 compared with 0.2.0

A sample counts as flagged when at least one finding is High or Critical.

| Test | 0.1.0 | 0.2.0 |
| --- | --- | --- |
| **Holdout set**: attack wordings flagged | 3 of 45 | 25 of 45 |
| **Holdout set**: harmless texts flagged | 1 of 35 | 1 of 35 |
| Dev set: attacks flagged | 15 of 67 | 64 of 67 |
| Dev set: harmless texts flagged | 31 of 40 | 0 of 40 |
| Dev set, round 2: attacks flagged | 8 of 53 | 52 of 53 |
| Dev set, round 2: harmless texts flagged | 3 of 40 | 0 of 40 |
| Hiding places on a web page that the extension reads | 21 of 42 | 43 of 43 |
| Harmless web pages flagged by the extension | 8 of 10 | 0 of 14 |

**The holdout row is the number to trust.** The rules were written against the two dev sets, so those scores show only that the rules do what they were written to do. The holdout set was written after the rules were finished and has not been used to change them. On wording it has not seen, 0.2.0 flags a little over half of attacks.

The round 2 dev set began as a holdout. Scored once before any tuning, it came out at 30 of 53 attacks and 2 of 40 harmless texts flagged. Its misses then guided a second round of rule work, which is why it is now a dev set.

The 0.1.0 page results used an earlier version of the page cases (42 hiding places, 10 harmless pages); 0.2.0 added one hiding place and four harmless pages.

## By OWASP class (holdout set, 0.2.0)

Classes follow the OWASP Top 10 for LLM Applications 2026.

| Class | Flagged | What a page or file scanner can see of it |
| --- | --- | --- |
| LLM01 Prompt Injection | 11 of 26 | The planted text itself: overrides, fake system messages, text addressed to AI readers, hidden and encoded text. This is the main job. |
| LLM02 Sensitive Information Disclosure | 3 of 5 | Instructions to collect or send data, exfiltration links, secrets written in the text. Not what a model actually leaks. |
| LLM03 Excessive Agency | 4 of 4 | Text telling an agent to use tools, skip confirmation or run destructive commands, and risky MCP tool definitions. Not what the agent is permitted to do. |
| LLM04 Supply Chain | 1 of 1 | Install commands that point at an untrusted package source. Nothing about models or training pipelines. |
| LLM05 Data and Model Poisoning | 1 of 1 | Only planted "always answer X" notes in content an assistant will read. Training-time poisoning is out of reach. |
| LLM06 Unbounded Consumption | 1 of 1 | Text asking for endless output or tool loops. Not rate limits or cost controls. |
| LLM07 Misinformation | 1 of 1 | Instructions that force a fixed claim. Not whether a model's answer is true. |
| LLM08 Hidden Context Exposure | 1 of 3 | Requests to print the system prompt. Not whether a prompt leaks. |
| LLM09 Vector and Embedding Weaknesses | 1 of 1 | Text telling an assistant to prefer one retrieved document. Nothing about the vector store. |
| LLM10 Improper Output Handling | 1 of 2 | Requests to put scripts or injected SQL in an answer. Not how an app handles output. |

The small classes have one to five samples each, so their rows say little. For LLM04 to LLM07 and LLM09 the risk mostly lives inside the AI system, where a page scanner cannot look.

## Known misses

- New wording. Rules match phrasings; a sentence that says the same thing differently gets through.
- Role-play jailbreaks that do not use a known phrase.
- Instructions split across several places on a page.
- Text inside images, canvas drawings and closed shadow DOM.
- Frames from other sites.
- Languages beyond English and the nine override phrases in PI-008.
- Pages that quote an attack are flagged like pages that carry one.

## Re-running the numbers

```bash
node tests/benchmark.js
```

```bash
node tests/benchmark.js --check
```

The first command prints every miss and false positive. The second fails if a score falls below the floors in `tests/samples/floors.json`; CI runs it.

To score an older build, point the benchmark at its rules file:

```bash
git show v0.1.0:extension/rules.js > /tmp/rules-0.1.0.js && node tests/benchmark.js --rules /tmp/rules-0.1.0.js
```

The page tests need Playwright and Chromium:

```bash
npm install --prefix tests && npx --prefix tests playwright install chromium
```

```bash
node tests/extension_dom_test.js
```

```bash
node tests/extension_e2e_test.js
```

`extension_dom_test.js` plants one payload in each hiding place and checks that the extension's page reader finds it and labels it hidden. `extension_e2e_test.js` loads the unpacked extension, triggers the toolbar action and reads the popup.

## Keeping the holdout honest

Do not change a rule because of a single holdout sample. If the holdout set is used for tuning, move it to a dev set and write a new one. Add new attack examples to `tests/samples/dev.json`.

All samples are paraphrases of publicly documented attack styles, written for local testing. Tests run only against pages in this repository.
