# Consola institucional por rol — build estático servido por nginx.
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json ./
RUN npm install
COPY . .
# URL del gateway vista desde el navegador. Por defecto misma origin en /api
# (el borde Caddy enruta /api al gateway), así no hay CORS entre superficies.
ARG VITE_API_URL=/api
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build

FROM nginx:1.27-alpine
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
