# What Netra is for

**Who:** people who look after a private network, such as developers with many
test systems, administrators of small teams, and people with a lab at home.

**The questions it answers**

- What runs on this address, and whose is it?
- Where is that web application, whose port nobody remembers?
- What is new or different since last week?
- Which services deserve a look, for example a page without encryption or a
  certificate about to expire?

**Principles**

1. Nothing is sent before the user has seen and approved exactly what.
2. An observation, a guess and a statement of the user are never mixed up.
3. "No answer" is not "gone", and "open" is not "vulnerable".
4. Everything stays on the user's computer.
5. Nothing runs that the user did not start, and one command stops all of it.

**In version 1:** private IPv4 on Linux on amd64; approved scans; identification
of common services and of web applications; the application directory;
comparison, findings and baselines; monitoring; reports; import of Nmap XML;
command line and dashboard.

**Not in version 1:** see [LIMITATIONS](LIMITATIONS.md) and
[ROADMAP](ROADMAP.md).
