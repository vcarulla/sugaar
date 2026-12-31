# How the priority is worked out

No algorithm is accepted as "the best". This one starts from the most recent rule used by a government, adds the signal
that best predicted attacks in our measurement, and states where it departs from that rule and why.

## What it looks at

| Data | Where it comes from |
|---|---|
| Whether it is already exploited | KEV, the CISA analysis (SSVC) or a custom source |
| Whether the attack can be automated | CISA analysis; if missing, deduced from the CVSS vector |
| Whether it gives total control | CISA analysis; if missing, deduced from the CVSS vector |
| Probability of exploitation within 30 days | EPSS |
| Whether the host can be reached from the internet | The inventory. Unconfirmed counts as internet |

A "full attack" is one that can be automated **and** gives total control. If nobody analyzed the vulnerability, Sugaar
assumes the same as CISA: that it cannot be automated and that it gives total control.

## The rules

The first one that is met applies.

| Priority | On the internet or unconfirmed | Internal | Deadline |
|---|---|---|---|
| P1 | Already exploited, and it can be automated or gives total control. Or a full attack with EPSS ≥ 10% | Already exploited, with a full attack | 3 days |
| P2 | The others already exploited. Or a full attack. Or EPSS ≥ 10% | The others already exploited | 14 days |
| P3 | Can be automated or gives total control, with EPSS ≥ 1% | EPSS ≥ 10% | 30 days |
| P4 | Can be automated or gives total control | Can be automated. Or gives total control, with EPSS ≥ 1% | 60 days |
| P5 | The rest | The rest | Next update |

Then the importance of the host counts: high moves it up one step from P2 to P4; low moves it down one, except what is
already exploited. Within each priority, what is already exploited goes first, then what ransomware uses, and then the
highest EPSS and the highest CVSS. Packages the system no longer offers stay in P5, unless they are exploited.

When CISA also asks to look for traces of an intrusion, Sugaar says so too.

## Where it departs from CISA

The table of directive [BOD 26-04](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk)
has 16 rows. With a low EPSS, 12 give the same deadline. The other 4 are vulnerabilities on the internet **without
confirmed exploitation**, and Sugaar gives more time:

| Vulnerability on the internet, without confirmed exploitation | CISA | Sugaar with a low EPSS |
|---|---|---|
| Full attack | 3 days | 14 days |
| Can be automated, partial control | 14 days | 60 days; 30 with EPSS ≥ 1% |
| Total control, not automatable | 14 days | 60 days; 30 with EPSS ≥ 1% |
| Neither | 60 days | Next update |

The reason: those rows put half of all vulnerabilities at 14 days or less. If half is urgent, nothing is.
**Anyone who has to comply with the directive must use CISA's deadlines.** With a high EPSS, on the other hand, Sugaar can
be stricter than CISA.

## How it was measured

We stood on a past date, with the vulnerabilities from 2020 onwards that were not in KEV, and looked at which ones were
added later. EPSS is the one of that day, and the CISA analysis of those that were added was read as it was that day.
Each cell is cumulative: **how much must be handled / how many of the exploited ones it covers**.

| Rule, for a host on the internet | Period | Up to P1 | Up to P2 | Up to P3 | Up to P4 |
|---|---|---|---|---|---|
| Sugaar | Mar–Jun 2026 | 1.1% / 9% | 11.7% / 57% | 16.7% / 74% | 51.1% / 91% |
| | Jul–Dec 2026 | 0.7% / 20% | 10.6% / 40% | 20.5% / 55% | 51.1% / 82% |
| CISA table | Mar–Jun 2026 | 9.4% / 22% | 50.5% / 91% | 50.5% / 91% | 100% / 100% |
| | Jul–Dec 2026 | 9.1% / 36% | 50.7% / 80% | 50.7% / 80% | 100% / 100% |
| Previous Sugaar | Mar–Jun 2026 | — | — | 3.4% / 43% | 16.0% / 61% |
| | Jul–Dec 2026 | — | — | 2.2% / 24% | 15.0% / 49% |
| EPSS only (10%, 5%, 2%, 1%) | Mar–Jun 2026 | 3.4% / 43% | 4.9% / 48% | 8.2% / 48% | 12.6% / 61% |
| | Jul–Dec 2026 | 2.2% / 24% | 3.4% / 29% | 8.5% / 38% | 20.4% / 49% |
| CVSS only (9, 7, 4) | Mar–Jun 2026 | 13.9% / 26% | 52.1% / 91% | 97.3% / 100% | — |
| | Jul–Dec 2026 | 13.7% / 45% | 52.3% / 76% | 97.2% / 100% | — |

To repeat it: `scripts/measure-priorities.py FOLDER 2026-06-30 2026-12-30`.

Then, with the rule already closed, it was tested on two periods nobody had looked at (July 2025 to March 2026).
The four together have 142 exploited vulnerabilities. **For the same amount of work:**

| Up to | Work | Sugaar | Sorting by EPSS | Sorting by CVSS |
|---|---|---|---|---|
| P2 | 11.6% | 45% | 46% | 31% |
| P3 | 18.0% | 58% | 51% | 43% |

It is better than CVSS. **It does not predict better than EPSS alone**: up to P2 they tie, and the advantage up to P3 is
small and doubtful. What it adds is taking exposure and damage into account, and giving an explained deadline, without
losing accuracy.

The detail, with intervals and theory, is in the [technical report](paper/paper.pdf). It is not an academic paper and
does not claim to be one: it is for anyone who wants to know how the weighing is done.

A public proof of concept did **not** improve the prediction: it did as well as chance, or worse. That is why it is shown,
but does not change the priority.

## Limits

- There are few cases: 142 vulnerabilities in four periods. They are useful to compare rules, not to promise a percentage.
- The rules were chosen by looking at the two 2026 periods of the first table. The other two are earlier: measuring with
  new dates is still to be done.
- KEV does not record everything that is exploited, and it cares more about the products the US government uses.
- Most of those added to KEV in those months were published after the starting date, and are not in the measurement.
  Against those, updating often is what helps.
- The CVSS used to measure is the current one, not the one of that day.
- **No rule catches everything.** A P5 can also be exploited: that is why you still have to update.
- The order by ransomware and the step for importance are our own judgment: they could not be measured.

## What was ruled out

- **Multiplying CVSS by EPSS.** FIRST, which publishes EPSS, advises against it: one is a ranking and the other a
  probability.
- **LEV, from NIST** ([CSWP 41](https://doi.org/10.6028/NIST.CSWP.41)). It estimates whether something was already
  exploited. Its authors make clear that the margin of error is not known yet.
- **The percentages of "Vulnerability Management Chaining"** ([arXiv 2506.01220](https://arxiv.org/abs/2506.01220)).
  It also combines KEV, EPSS and CVSS, but takes the highest EPSS of the whole period, which may be later than the attack.

The 10% of EPSS is not an official value: [FIRST](https://www.first.org/epss/faq) says there is no universal threshold.

## Old vulnerabilities without a version

NVD recorded many old vulnerabilities for "all versions", without saying which one fixes them. In the programs Sugaar reads
on a Mac, those vulnerabilities go to P5 if they are more than five years old and there is no confirmed exploitation. The
five years are our own choice, not measured. The rest of the inventory does not do this: on an old device, a vulnerability
that was never fixed may still be open.
