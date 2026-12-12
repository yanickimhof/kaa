# Changelog

## Unreleased

- Choose how long a critical device may stay offline before Kaa alerts you (15 min to 24 h), for locks and sensors that sleep.

## 0.3.0 — 2026-12-11

- New `scan.trusted_networks` setting. Away from those networks (office, hotspot, travel), Kaa probes nothing, records nothing and leaves your inventory and score untouched.
- Internet outages now say where the break is (router answering or not), are ignored off trusted networks, and a Mac waking from sleep no longer counts as an outage.

## 0.2.0 — 2026-11-21

- Redesigned interface: fluid device drawer you can drag and interrupt, translucent materials, tighter typography.
- Installable as an app: "Install Kaa" in Chrome, "Add to Dock" in Safari.
- Radio device groups open by default so every device name is visible.
- Honours reduced motion, reduced transparency and increased contrast.

## 0.1.0 — 2026-11-20

First public release.

- Device map with the evidence behind every identification.
- Security checks, health score and alerts, including known exploited flaws (CISA KEV).
- Internet card: live latency, trends, per-device presence over 7 days.
- Optional AI analyst, Internet exposure check, Tado and Netatmo radio devices.
- macOS menu bar icon and background service, English and French.
