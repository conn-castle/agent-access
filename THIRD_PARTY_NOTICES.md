# Third-Party Notices

The [PolyForm Perimeter License 1.0.1](LICENSE) in this repository covers Agent
Access itself. It does not cover the vendored components listed below, which
remain under their own licenses and copyright holders.

This file is the canonical inventory of vendored third-party content committed
into the repository.

## Vendored Components

| Path | Upstream | License | Copyright |
| --- | --- | --- | --- |
| `web/fonts/inter.woff2` | [Inter](https://github.com/rsms/inter) via [Fontsource](https://fontsource.org/fonts/inter) | [SIL OFL 1.1](web/fonts/inter-OFL.txt) | Copyright 2020 The Inter Project Authors |
| `.agent-layer/instructions-imported/rules.md` | [nicholasjconn/skills](https://github.com/nicholasjconn/skills) (`instructions/rules.md`) | MIT | Copyright (c) 2026 Nicholas J. Conn |
| `.agent-layer/skills-imported/request-human-code-review/` | [nicholasjconn/skills](https://github.com/nicholasjconn/skills) (`skills/development/request-human-code-review`) | MIT | Copyright (c) 2026 Nicholas J. Conn |
| `.agent-layer/skills-imported/request-human-html-review/` | [nicholasjconn/skills](https://github.com/nicholasjconn/skills) (`skills/tools/request-human-html-review`) | MIT | Copyright (c) 2026 Nicholas J. Conn |
| `.agent-layer/skills-imported/playwright/` | Playwright project via [nicholasjconn/skills](https://github.com/nicholasjconn/skills) (`skills/tools/playwright`) | Apache-2.0 | Copyright (c) Microsoft Corporation |
| `.agent-layer/skills-imported/{audit-documentation,audit-memory,audit-tests,auto-skill-loop,find-docs,implement,interface-audit,ship-pr,tavily-web}/` | [nicholasjconn/skills](https://github.com/nicholasjconn/skills) | MIT | Copyright (c) 2026 Conn Castle Studios |

Imported instructions and skills are managed by Agent Layer; their upstream
commits and content hashes are recorded in
[`.agent-layer/instructions.lock.json`](.agent-layer/instructions.lock.json) and
[`.agent-layer/skills.lock.json`](.agent-layer/skills.lock.json).

## MIT License — Copyright (c) 2026 Nicholas J. Conn

Applies to `.agent-layer/instructions-imported/rules.md`,
`.agent-layer/skills-imported/request-human-code-review/`, and
`.agent-layer/skills-imported/request-human-html-review/`.

```text
MIT License

Copyright (c) 2026 Nicholas J. Conn

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## MIT License — Copyright (c) 2026 Conn Castle Studios

Applies to `.agent-layer/skills-imported/audit-documentation/`,
`audit-memory/`, `audit-tests/`, `auto-skill-loop/`, `find-docs/`,
`implement/`, `interface-audit/`, `ship-pr/`, and `tavily-web/`. Each directory
retains its full MIT `LICENSE` file.

## Apache License 2.0 — Copyright (c) Microsoft Corporation

Applies to `.agent-layer/skills-imported/playwright/`. The full license text is
retained at
[`.agent-layer/skills-imported/playwright/LICENSE`](.agent-layer/skills-imported/playwright/LICENSE).
