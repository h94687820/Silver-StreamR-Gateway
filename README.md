Silver-StreamR Gateway

Secure backend gateway for Silver-StreamR Android.

Architecture

- Android Native application as the client.
- Cloudflare Worker as the secure API gateway.
- Primary BaaS as the backend data service.

Security

- Primary BaaS credentials must never be embedded in the Android APK.
- Secrets must be stored in Cloudflare Worker Secrets.
- All client requests must be authenticated and validated.

Project status

Initial setup. No production deployment yet.
