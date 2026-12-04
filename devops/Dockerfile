# Image used on AWS. Build it from the repo root:
#   docker build -f devops/Dockerfile -t clinic-web .
# Locally, docker-compose.yml mounts ./frontend into the container.
# On AWS there is no source checkout inside the container, so the
# frontend is copied into the image instead.
FROM node:20-alpine

WORKDIR /app

COPY backend/package*.json ./
RUN npm install --omit=dev && npm cache clean --force

COPY backend/ ./
COPY frontend/ ./public/

# Run as the unprivileged "node" user that ships with the image
RUN chown -R node:node /app
USER node

EXPOSE 3000
CMD ["node", "server.js"]
