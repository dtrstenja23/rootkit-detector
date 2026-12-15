# rkd — rootkit detektor (projekt SIS)

Detekcija rootkita na Linuxu: **unakrsni pogled** (isti podatak preko visoke i
niske razine — nepodudarnost = sumnja), **provjera integriteta** binarki i
**agregator** za chkrootkit, rkhunter i unhide.
Testirano na: Linux Mint 22 (baza Ubuntu 24.04), kernel 6.14, ext4, VirtualBox. Pokretati **samo u izoliranoj VM-i**.

## Build

```bash
sudo apt install build-essential libssl-dev chkrootkit rkhunter unhide
make          # -> ./rkd
make tests    # -> tests/hide_readdir.so
```

Ako rkhunter javi `Invalid WEB_CMD configuration option`, u
`/etc/rkhunter.conf` postavi `WEB_CMD=""`.

## Uporaba

```bash
sudo ./rkd baseline rkd-baseline.txt --ext     # na ČISTOM sustavu
sudo ./rkd scan --integrity rkd-baseline.txt --ext --json rkd.json --label diamorphine
```

| Opcija | Značenje |
|---|---|
| `--integrity <datoteka>` | M4 s danim baseline-om |
| `--dir <putanja>` | M2 direktorij (više puta; zadano `/ /tmp /var/tmp /etc /root /usr/bin /dev /dev/shm`) |
| `--no-raw` | M2 bez izvora C (`debugfs`) |
| `--no-proc` / `--no-files` / `--no-modules` / `--no-preload` | preskoči provjeru |
| `--ext` | pokreni chkrootkit, rkhunter, unhide |
| `--ext-timeout <s>` | najdulje trajanje jednog alata (zadano 1800) |
| `--logdir <dir>` | sirovi izlazi alata (zadano `rkd-logs`) |
| `--json <datoteka>` | izvještaj za evaluacijsku matricu |
| `--label <tekst>` | oznaka scenarija |

Povratni kod: `0` = nema ALERT, `1` = ima ALERT, `2` = kriva uporaba.

## Moduli

| Modul | Uspoređuje | Hvata | Ne hvata |
|---|---|---|---|
| **M1** `view_proc` | `readdir(/proc)` vs brute-force `kill(pid,0)` | skrivene procese (i Diamorphine) | hook na `kill` |
| **M2** A↔B | `readdir()` vs sirovi `getdents64` | userland hook (LD_PRELOAD) | kernel hook |
| **M2** B↔C | `getdents64` vs sirovi ext4 (`debugfs`) | kernel hook na `getdents64` (LKM) | tmpfs (`/dev`, `/dev/shm`), hook na čitanje diska |
| `ld_preload` | `/etc/ld.so.preload`, `LD_PRELOAD` | perzistenciju userland rootkita | — |
| **M3** `view_modules` | `/proc/modules` vs `/sys/module`; taint jezgre; `/dev/kmsg` | module skrivene iz `lsmod` | modul skriven i iz sysfs-a, ako nije prvi out-of-tree modul nakon boota |
| **M4** `integrity` | SHA-256 vs baseline | izmijenjene binarke na disku | hookove u memoriji |
| agregator | chkrootkit, rkhunter, unhide | potpise poznatih rootkita | ovisi o alatu |

Napomene za izvještaj:

- **M1** je reimplementacija `unhide brute`. Niti se preskaču (`Tgid != pid`), a
  `/proc` se čita dvaput zbog utrke.
- **M2** C se uspoređuje s B, a ne s A, da se userland hook ne pripiše jezgri.
- **M3** taint i kmsg ne razlikuju skriven modul od modula uklonjenog
  `rmmod`-om, pa je to WARN. ALERT je samo ako se slažu oba izvora.
- Agregator razvrstava nalaze heuristički; mjerodavan je sirovi log
  u `<logdir>/<alat>.log`.
- rkhunter se pokreće s `--disable possible_rkt_strings` jer je taj test
  srušio VM (kernel 6.14, VirtualBox).
- Pod LD_PRELOAD rootkitom `unhide` i chkrootkit uspoređuju i s izlazom `ps`-a;
  ako hook sruši `ps`, gotovo svi procesi izgledaju skriveno (lažni ALERT-i).
- Ono što user-space alat ne vidi pokriva Volatility 3
  (`linux.hidden_modules`, `linux.check_syscall`, `linux.psscan`).

## Evaluacija

```bash
sudo ./scripts/eval_run.sh clean          # -> results/clean/
sudo ./scripts/eval_run.sh diamorphine
sudo ./scripts/eval_run.sh vlastiti_rootkit
```

Svaki `results/<oznaka>/` sadrži sljedeće datoteke:

- `rkd.txt`
- `rkd.json`, u kojem je `summary.by_source` jedan redak matrice
- `logs/*.log`
- `system.txt`

> Rootkite pokretati samo u VM-i bez interneta, sa snapshotom čistog stanja.

## Struktura

```
include/rkd.h          sučelja
src/main.c             naredbe baseline | scan
src/report.c           ispis, sažetak, JSON
src/view_proc.c        M1
src/view_files.c       M2 (readdir / getdents64 / debugfs)
src/view_modules.c     M3
src/integrity.c        M4 + ld.so.preload
src/aggregator.c       chkrootkit / rkhunter / unhide
tests/hide_readdir.c   testni LD_PRELOAD hook
scripts/eval_run.sh    jedan scenarij evaluacije
```
