# Supplementary material (JISA)

Supplementary material of the journal article *Mandates for AI agents with ICP-Brasil certificates: design,
bounded formal analysis and six months of revocation measurement*: the details of the formal model that
Section 4 of the article summarizes (assertions of the mandate model, the representative and time-stamp
modules, and the adversarial vectors case by case). It was Appendix A until 29 Dec 2026 and was taken out
of the article to keep it within the 20 pages of JISA; the article states it is archived with this library,
so it lives here and is deposited with the library's research release.

## Contents

| File | What |
| --- | --- |
| [supplement.pdf](supplement.pdf) | compiled supplement, as submitted |
| [supplement.tex](supplement.tex) | LaTeX root (XeLaTeX) |
| [sections/supplement-formal.tex](sections/supplement-formal.tex) | the supplement's text |
| [figs/alloy-asserts.als](figs/alloy-asserts.als) | assertions of `mandate.als` with each check's scope, generated from the model file in [docs/formal](../../../docs/formal) |

## Source and sync

Copied from the private paper repository (`kya-paper`, `revista/supplement.tex`,
`revista/sections/supplement-formal.tex`, `revista/figs/alloy-asserts.als`, `revista/supplement.pdf`) at
commit `dd6d5d3` on 29 Dec 2026. The paper repository stays the editing source until submission; if the
supplement changes there, re-copy these four files here before the research release that is deposited, so the
archived supplement never diverges from the submitted one.

## Compiling

```sh
latexmk -xelatex supplement.tex
```
