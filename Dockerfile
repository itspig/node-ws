FROM node:20-alpine3.20

WORKDIR /app

COPY package.json index.js komari-v2.js ./

RUN npm install --omit=dev && chmod +x index.js

EXPOSE 3000

CMD ["node", "index.js"]
