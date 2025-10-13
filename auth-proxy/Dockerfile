FROM node:18-alpine

WORKDIR /app

# install deps
COPY package.json ./
RUN npm install --omit=dev

# copy app code + blocklist
COPY app.js ./app.js
COPY blocklist.txt ./blocklist.txt

EXPOSE 8443
CMD ["node", "app.js"]
