# Imported observations

Tier 3 accepts a local JSON trace with `apk_sha256`, `source`, a timezone-aware `collected_at`, and an `events` array. Each event needs `kind`, `observation` and `location`. A digest match binds the supplied report to the intended file identity. The collector remains responsible for its truthfulness.

The investigator never installs or executes a submitted APK. Emulation on the team laptop would introduce containment and coverage issues, particularly for environment-sensitive apps. Unreadable stages stay in the case as explicit gaps. An unrelated trace cannot clear a gap.
