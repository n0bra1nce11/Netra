# Benchmarks

Measured with `make bench` on 30 December 2026. These are measurements of one
computer, not promises.

| | |
|---|---|
| Commit | `6594b6fb4f7cf307b69abf0a44dc9a2099e41687`, built with Go 1.27.5 for linux/amd64 |
| Processor | 11th Gen Intel Core i7-11800H, 2.30 GHz, 16 threads; a laptop, load average 3.6 at the start |
| Memory, system | 23 GiB, Linux 7.1.5 (Kali) |
| Browser | Chromium 156, without a window |

## The program in use

The lab is an isolated network in the kernel of the same computer, so there is
no delay from cables or switches.

| What | Result |
|---|---|
| `netra version`, whole process | median 2.6 ms, slowest 3.0 ms of 20 |
| Scan of 14 addresses with 20 ports at the default limits | 16.2 s, 62 connection attempts on the wire, at most 7 in any second |
| Ctrl-C until the process has ended and saved its partial result | median 4.5 ms, slowest 6.3 ms of 10 |
| `netra monitor start` until the background process answers | 105 ms |
| Background process, monitoring on, nothing due, 20 s | 16.3 MiB resident, no measurable processor time, no packets sent |
| Overview page until its data is on screen | median 98 ms, slowest 109 ms of 10 |
| Services page | median 141 ms, slowest 171 ms of 10 |
| Topology page | median 114 ms, slowest 146 ms of 10 |

**How fast is a scan?** The limits decide, not the program. The default allows
20 attempts per second and 32 connections at a time, at most 4 of them to one
address. In the scan above, 12 of the 14 addresses stayed silent, so most of the
time went into waiting for answers that never came. The calculated least time in
a preview uses only the limits and is no measurement.

## Parts of the program

The data set is synthetic: a full /24 network with 254 devices, 2032 services
and 508 web endpoints; each scan has 30 ports per address. Median of 5
repetitions, with the fastest and slowest.

```
BenchmarkPreview                   median of 5:      0.109 ms  (0.105 to 0.111)      98.2 KiB allocated
BenchmarkCheck                     median of 5:      0.039 ms  (0.038 to 0.040)       9.6 KiB allocated
BenchmarkClassifyGreeting          median of 5:      0.003 ms  (0.003 to 0.003)       0.1 KiB allocated
BenchmarkImport                    median of 5:    154.416 ms  (148.071 to 168.372)   29763.3 KiB allocated
BenchmarkCompare                   median of 5:      2.728 ms  (2.697 to 2.874)    2982.1 KiB allocated
BenchmarkSaveScan                  median of 5:    154.274 ms  (149.362 to 169.304)   34762.3 KiB allocated
BenchmarkQuery/devices             median of 5:      0.248 ms  (0.225 to 0.253)      86.2 KiB allocated
BenchmarkQuery/services-search     median of 5:      0.580 ms  (0.560 to 0.639)      15.6 KiB allocated
BenchmarkQuery/findings            median of 5:      1.526 ms  (1.494 to 1.711)     126.7 KiB allocated
BenchmarkReport/json               median of 5:    120.398 ms  (107.075 to 122.853)   45165.0 KiB allocated
BenchmarkReport/csv                median of 5:    108.055 ms  (104.309 to 116.009)   34628.7 KiB allocated
BenchmarkReport/html               median of 5:    135.094 ms  (133.115 to 138.733)   46715.5 KiB allocated
```

- **Preview** plans a scan, **Check** is the examination before each connection,
  with a simulated network.
- **Import** reads the network as an Nmap file, **SaveScan** stores a scan with
  its inventory, changes and findings, **Compare** compares two scans.
- **Query** reads one page of a list, **Report** makes a whole report.

## Not measured

Real networks with loss and delay, Wi-Fi, several thousand stored runs, slower
computers, and other browsers.
