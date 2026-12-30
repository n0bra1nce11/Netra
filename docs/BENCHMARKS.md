# Benchmarks

Measured with `make bench` on 30 December 2026. These are measurements of one
computer, not promises.

| | |
|---|---|
| Commit | `b98345ed3c163e06e057a32e3b140bb2fb3586cc`, built with Go 1.27.5 for linux/amd64 |
| Processor | 11th Gen Intel Core i7-11800H, 2.30 GHz, 16 threads; a laptop, load average 7.2 at the start, falling, from work that had just ended |
| Memory, system | 23 GiB, Linux 7.1.5 (Kali) |
| Browser | Chromium 156, without a window |

## The program in use

The lab is an isolated network in the kernel of the same computer, so there is
no delay from cables or switches.

| What | Result |
|---|---|
| `netra version`, whole process | median 2.5 ms, slowest 3.3 ms of 20 |
| Scan of 14 addresses with 20 ports at the default limits | 16.2 s, 62 connection attempts on the wire, at most 7 in any second |
| Ctrl-C until the process has ended and saved its partial result | median 4.8 ms, slowest 6.7 ms of 10 |
| `netra monitor start` until the background process answers | 106 ms |
| Background process, monitoring on, nothing due, 20 s | 16.8 MiB resident, no measurable processor time, no packets sent |
| Overview page until its data is on screen | median 101 ms, slowest 114 ms of 10 |
| Services page | median 130 ms, slowest 165 ms of 10 |
| Topology page | median 121 ms, slowest 139 ms of 10 |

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
BenchmarkPreview                   median of 5:      0.116 ms  (0.112 to 0.117)      98.4 KiB allocated
BenchmarkCheck                     median of 5:      0.040 ms  (0.039 to 0.047)       9.6 KiB allocated
BenchmarkClassifyGreeting          median of 5:      0.003 ms  (0.003 to 0.003)       0.1 KiB allocated
BenchmarkImport                    median of 5:    169.235 ms  (150.789 to 193.003)   29745.3 KiB allocated
BenchmarkCompare                   median of 5:      2.765 ms  (2.668 to 2.911)    2982.1 KiB allocated
BenchmarkSaveScan                  median of 5:    158.568 ms  (154.993 to 173.862)   33675.9 KiB allocated
BenchmarkQuery/devices             median of 5:      0.252 ms  (0.242 to 0.267)      86.1 KiB allocated
BenchmarkQuery/services-search     median of 5:      0.645 ms  (0.585 to 0.682)      15.6 KiB allocated
BenchmarkQuery/findings            median of 5:      1.612 ms  (1.570 to 1.732)     126.7 KiB allocated
BenchmarkReport/json               median of 5:    128.057 ms  (119.926 to 136.315)   46000.1 KiB allocated
BenchmarkReport/csv                median of 5:    121.306 ms  (118.809 to 136.081)   38251.6 KiB allocated
BenchmarkReport/html               median of 5:    157.176 ms  (151.208 to 159.430)   48246.9 KiB allocated
```

- **Preview** plans a scan, **Check** is the examination before each connection,
  with a simulated network.
- **Import** reads the network as an Nmap file, **SaveScan** stores a scan with
  its inventory, changes and findings, **Compare** compares two scans.
- **Query** reads one page of a list, **Report** makes a whole report.

## Not measured

Real networks with loss and delay, Wi-Fi, several thousand stored runs, slower
computers, and other browsers.
