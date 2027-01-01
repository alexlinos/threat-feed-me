# Unraid Community Applications Template

This folder holds the Unraid Community Applications (CA) XML template for Threat Feed Me!.

## Local testing on Unraid

1. Copy [threat-feed-me.xml](threat-feed-me.xml) to your Unraid server as:
   `/boot/config/plugins/dockerMan/templates-user/my-threat-feed-me.xml`
2. Ensure `/mnt/user/appdata/threat-feed-me/data` and `/mnt/user/appdata/threat-feed-me/output` exist and are owned by `99:100` (`nobody:users`).
3. In the Unraid WebGUI, go to **Docker > Add Container**, choose `threat-feed-me` from **Select a template**, adjust the port or paths if needed, and click **Apply**.
4. Open `http://<unraid-ip>:8080/` and verify the dashboard loads and feeds begin ingesting.

## Submitting to Unraid Community Applications (CA)

1. Host the template in a dedicated GitHub repository (for example `unraid-templates`) or point CA at the raw template repository.
2. Optionally open a support thread on the Unraid Forums under **Docker Containers** and update `<Support>` in `threat-feed-me.xml` to point to that thread.
3. Submit the repository using the official CA Application Submission process.

## Important template choices

- **`--user 99:100`:** Runs the container as Unraid's default `nobody:users` UID/GID so bind-mounted appdata directories work without manual `chown` fixes.
- **`--stop-timeout 600`:** Gives database migrations up to 10 minutes to finish cleanly during upgrades, matching `stop_grace_period: 10m` in `docker-compose.yml`. Unraid's default 10-second stop timeout would SIGKILL an in-progress migration.
- **No blank API key variables:** Feed API keys (`OTX_API_KEY`, `HONEYDB_API_ID`, `HONEYDB_API_KEY`, `URLHAUS_AUTH_KEY`) are intentionally omitted from the template. Unraid passes blank `<Config>` variables as empty strings (`-e KEY=""`), which would shadow keys saved through the dashboard UI in `/app/data/.env`. Add keyed feeds in the dashboard UI instead.
