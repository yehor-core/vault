# The demo is static: Node builds it, nginx serves it. HTTPS comes from the server's shared Caddy (D-100).
FROM node:26-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
# --ignore-scripts: `prepare` installs the git hook, which a build has no use for.
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build:demo

FROM nginx:alpine
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/demo-dist /usr/share/nginx/html
EXPOSE 80
