# One image for both demo services; compose picks app.js or honeypot.js
FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY app.js honeypot.js ./
USER node
CMD ["node", "app.js"]
