<h3 align="center">kazekiri</h3>

<p align="center"><em>yet another wifi-pentesting orchestrator (a TUI, eventually)</em></p>

kazekiri (風切り, "wind-cut" - the flight feathers a bird steers with) is an AP-agnostic WPS attack orchestrator. You put a card in monitor mode, point it at a target BSSID, and it drives the right WPS attack - routing between reaver and bully, cheapest method first - then reports the recovered PIN and WPA passphrase.

It does the attack only, nothing else. Readying a radio and standing up any lab AP belong to the caller - a [wifnix](https://github.com/identityapproved/wifnix) box, in my case. kazekiri attacks whatever BSSID you name, and never one you did not.

I build it module by module while working through the Hack The Box CWPE path: each wireless technique I learn turns into a capability here. So it is early and incomplete - today it does WPS and nothing else. If you need something that works now, reach for [wifite2](https://github.com/derv82/wifite2), [airgeddon](https://github.com/v1s1t0r1sh3r3/airgeddon) or [Wiflux](https://github.com/Leadrogue/Wiflux) instead.

Use it only against networks you own or are explicitly authorized to test.

## ⿻ Installation

With Nix (flakes):

```sh
nix run github:identityapproved/kazekiri -- wps --help
```

Or hack on it:

```sh
nix develop          # rustc, cargo, clippy and the wrapped tools on PATH
cargo build --release
cargo test           # scraper + routing tests, no radio needed
```

The packaged binary is wrapped with reaver, bully, iw and aircrack-ng on PATH, so it finds them under sudo.

## (✿ᴗ͈ˬᴗ͈)⁾⁾ Usage

Put your card in monitor mode first - on a wifnix box `sudo wifi-mon-up` gives you `mon0` - then point kazekiri at a target:

```sh
# known PIN: prove it, read back the PSK
sudo kazekiri wps --iface mon0 --bssid <bssid> --channel 1 --pin 12345670

# unknown PIN: online brute (drop --pin)
sudo kazekiri wps --iface mon0 --bssid <bssid> --channel 1

# Pixie Dust first, then fall back to the online PIN
sudo kazekiri wps --iface mon0 --bssid <bssid> --channel 1 --pixie
```

| Flag | Meaning |
| --- | --- |
| `-i, --iface` | attacker interface, already in monitor mode |
| `-b, --bssid` | target BSSID (required; never attacks an unnamed target) |
| `-c, --channel` | target channel |
| `-p, --pin` | known or partial PIN (omit to brute the 11k space) |
| `--pixie` | try Pixie Dust before the online PIN |
| `--bully` | force the bully engine |
| `--json` | emit the result as JSON |

kazekiri probes which engine is installed and whether reaver supports Pixie Dust, and routes accordingly.

## (●‿●) Status

Works now:

- WPS online PIN and Pixie Dust, through reaver or bully
- capability routing (reaver by default, bully on `--bully` or when reaver is missing or incapable) and cheapest-first ordering (Pixie before the online PIN)
- human-readable and `--json` output

Planned, roughly in order:

- target scan and scoring (wash / airodump) so you pick from a list instead of typing a BSSID
- a per-target plan across methods, not WPS alone
- WPA / PMKID capture with a crack ladder (hcxdumptool, hashcat: ESSID, vendor, dictionary, rules)
- a live TUI (ratatui)

Everything reuses the existing tools. A native Rust reimplementation may come later, starting with the offline Pixie Dust math; the one-module-per-tool wrapper boundary is where that would slot in.

## (っ✧ω✧)っ Credits

Inspired by [Wiflux](https://github.com/Leadrogue/Wiflux) - its "wrap the tools, route by capability, try the cheapest attack first" shape is the blueprint kazekiri follows.

Stands entirely on the tools it drives: [reaver-wps-fork-t6x](https://github.com/t6x/reaver-wps-fork-t6x) (reaver and wash), [bully](https://github.com/aanarchyy/bully), [pixiewps](https://github.com/wiire-a/pixiewps) and [aircrack-ng](https://github.com/aircrack-ng/aircrack-ng); [hashcat](https://github.com/hashcat/hashcat) joins with the WPA work.

## ⎙ License

MIT. Check the [LICENSE](LICENSE) file for more details.
