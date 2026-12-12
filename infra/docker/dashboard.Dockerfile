# ============================================================
# FCF Dashboard — multi-stage: node builder → nginx non-root
# Headers de segurança: CSP, HSTS, X-Content-Type-Options, X-Frame-Options
# Contexto de build: raiz do repo (dashboard/ é copiado explicitamente).
# ============================================================
FROM node:20-alpine AS builder

WORKDIR /app
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --ignore-scripts

COPY dashboard/ ./
# VITE_API_BASE_URL vazio => chamadas relativas /api (proxy do nginx)
ARG VITE_API_BASE_URL=
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL
RUN npm run build

FROM nginx:1.27-alpine AS runtime

# utilizador non-root (nginx 1.27-alpine já traz `nginx`; criamos uid fixo)
RUN addgroup -S appgroup -g 10001 && adduser -S appuser -G appgroup -u 10001

COPY --from=builder /app/dist /usr/share/nginx/html
COPY infra/docker/nginx/dashboard.conf /etc/nginx/conf.d/default.conf

# nginx não-root: pid/log em diretório gravável + porta 8080
RUN mkdir -p /var/cache/nginx /var/log/nginx /tmp \
 && chown -R appuser:appgroup /var/cache/nginx /var/log/nginx /usr/share/nginx/html \
 && sed -i 's|/var/run/nginx.pid|/tmp/nginx.pid|; s|user  nginx;|# user desativado (non-root)|' /etc/nginx/nginx.conf

USER appuser:appgroup

EXPOSE 8080

STOPSIGNAL SIGQUIT

ENTRYPOINT ["nginx", "-g", "daemon off;"]