FROM node:20-alpine AS builder

WORKDIR /app

# DO NOT bake any hardcoded IP — App.jsx uses window.location.hostname
# so it works from ANY machine on the network automatically

COPY package.json ./
RUN npm install

COPY . .
RUN npm run build

FROM node:20-alpine
WORKDIR /app
RUN npm install -g serve
COPY --from=builder /app/dist ./dist

EXPOSE 3000
CMD ["serve", "-s", "dist", "-l", "3000"]
