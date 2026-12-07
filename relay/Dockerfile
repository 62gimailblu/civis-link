FROM node:24-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY server.cjs ./
ENV HOST=127.0.0.1 PORT=18986
USER node
CMD ["node", "/app/server.cjs"]
