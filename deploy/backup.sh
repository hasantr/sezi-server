#!/usr/bin/env bash
# deploy/backup.sh — ATOMİK yedek (canlı-cp'nin bozuk-WAL riskini önler).
#
# SORUN: `.wrangler/state` altında D1 + DO-SQLite + (açıksa) R2 = ÜÇ ayrı store,
# hepsi SQLite (WAL modu). Servis ÇALIŞIRKEN `cp -r` = yarı-yazılmış WAL yakalar =
# BOZUK/tutarsız yedek. (Fable-denetim riski #3.)
#
# ÇÖZÜM: relay'i kısa süre durdur → rsync (tutarlı snapshot) → tekrar başlat.
# Duruş birkaç saniye; gece penceresinde yapılır (timer). Bu duruş AYNI ZAMANDA
# wrangler-dev uzun-ömür belirsizliğine (Fable riski #5) karşı GECE-RESTART görevi
# görür — iki ihtiyaç tek pencerede birleşir.
#
# Tarih damgası bash `date` ile üretilir (dış parametre gerekmez).
set -euo pipefail

STATE_DIR="${SEZI_STATE_DIR:-/var/lib/sezi/state}"
BACKUP_ROOT="${SEZI_BACKUP_DIR:-/var/lib/sezi/backups}"
KEEP="${SEZI_BACKUP_KEEP:-14}"          # kaç yedek saklanacak (gün ~= adet)
SERVICE="${SEZI_SERVICE:-sezi-relay}"

# A second copy on ANOTHER disk (optional). The backups above sit on the same disk as the state
# they copy, so a dead disk takes both. With SEZI_BACKUP_MIRROR set to a directory on another
# disk, every run ends by making that directory an exact copy of BACKUP_ROOT — after the relay is
# back up, so it adds no downtime. It runs only when SEZI_BACKUP_MIRROR_MOUNT (the other disk's
# mount point) really is a mount: an unplugged disk must not turn into a second copy on this one.
# A failed mirror is said loudly and never fails the backup that was just taken.
MIRROR="${SEZI_BACKUP_MIRROR:-}"
MIRROR_MOUNT="${SEZI_BACKUP_MIRROR_MOUNT:-}"

mirror_backups() {
	[ -n "$MIRROR" ] || return 0
	if [ -z "$MIRROR_MOUNT" ] || ! mountpoint -q "$MIRROR_MOUNT"; then
		echo "[sezi-backup] WARNING: mirror skipped — '$MIRROR_MOUNT' is not a mounted disk" >&2
		return 0
	fi
	echo "[sezi-backup] mirror → $MIRROR"
	# `rsync -a` copies BACKUP_ROOT's own mode onto the mirror, so it is closed afterwards.
	if mkdir -p "$MIRROR" && rsync -a --delete "$BACKUP_ROOT/" "$MIRROR/" && chmod 700 "$MIRROR"; then
		echo "[sezi-backup] mirror OK ($(du -sh "$MIRROR" 2>/dev/null | cut -f1))"
	else
		echo "[sezi-backup] WARNING: mirror to $MIRROR FAILED; the backup itself is fine" >&2
	fi
}

# `backup.sh --mirror-only`: copy what is already there, without stopping the relay.
if [ "${1:-}" = "--mirror-only" ]; then
	mirror_backups
	exit 0
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
DEST="$BACKUP_ROOT/state-$STAMP"

mkdir -p "$BACKUP_ROOT"

if [ ! -d "$STATE_DIR" ]; then
	echo "[sezi-backup] HATA: state dizini yok: $STATE_DIR" >&2
	exit 1
fi

echo "[sezi-backup] $SERVICE durduruluyor (tutarlı snapshot için)…"
systemctl stop "$SERVICE"

# Servis durdu → WAL flush'landı → tüm SQLite dosyaları tutarlı. rsync tam kopya.
echo "[sezi-backup] rsync → $DEST"
rsync -a --delete "$STATE_DIR/" "$DEST/"

echo "[sezi-backup] $SERVICE tekrar başlatılıyor…"
systemctl start "$SERVICE"

# Prune old backups: keep the newest KEEP, delete the rest.
# Ordered by NAME (state-YYYYMMDD-HHMMSS sorts by time), never by mtime: `rsync -a` above copies
# the state directory's own mtime onto every backup, so all of them share one mtime and an
# mtime sort deleted the backup just taken once KEEP existed (every night from 2026-11-07 on).
echo "[sezi-backup] eski yedekler budanıyor (sakla=$KEEP)…"
ls -1d "$BACKUP_ROOT"/state-* 2>/dev/null | sort -r | tail -n +"$((KEEP + 1))" | while read -r old; do
	echo "[sezi-backup]   siliniyor: $old"
	rm -rf "$old"
done

echo "[sezi-backup] TAMAM → $DEST"

mirror_backups
