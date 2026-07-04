FROM node:20-alpine

WORKDIR /app

# Install dependencies based on the preferred package manager
COPY package.json package-lock.json* ./
RUN npm ci

# Copy all files
COPY . .

# Expose the port Next.js runs on
EXPOSE 3000

# Start Next.js in development mode
CMD ["npm", "run", "dev"]
