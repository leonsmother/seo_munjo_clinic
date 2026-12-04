# seo_munjo_clinic

A deliberately leaky dental clinic app for our Data Privacy (26CSCN26H) project. The app leaks patient data on purpose; the detection script finds the leaks, and the hardening work fixes them.

## Run it locally

You need Docker Desktop.

```
copy .env.example .env        (Windows)   |   cp .env.example .env   (Mac/Linux)
docker compose up --build
```

Open http://localhost:3000. If you pulled a schema change, run `docker compose down -v` once first (it resets the local database).

## Who owns what

| Part | Owner | Where |
| --- | --- | --- |
| Frontend, key anonymity | Marihan | `frontend/`, key read from `PSEUDONYM_KEY` |
| Backend | Eman | `backend/` |
| TLS hardening, backend | Youssef | `backend/`, `devops/tls/`, `devops/deploy-settings.conf` |
| DevOps (AWS), detection script | Ghada | `devops/`, `.github/`, `detection/` |

## Folders

```
backend/      Express API + Postgres schema (db/init.sql)
frontend/     static pages served by the backend
detection/    leak detector script (finds personal data in plain HTTP traffic)
devops/       AWS deployment: Terraform, deploy scripts, AWS compose files, TLS starter
.github/      GitHub Actions pipeline (deploys to AWS; manual-only for now)
```

## Rules

- Never commit `.env`, passwords, keys or certificates. Ask Ghada to store secrets in AWS.
- Work on a branch, merge to `main` when it runs locally. Once deploys are on, `main` is the live demo site.
- On Windows, save `.sh` files with LF line endings (VS Code, bottom-right corner).

AWS details are in `devops/README.md`.
