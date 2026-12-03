import "dotenv/config";
import { betterAuth } from "better-auth";
import { mongodbAdapter } from "better-auth/adapters/mongodb";
import { MongoClient } from "mongodb";

// const mongoUri = process.env.MONGODB_URI;
// const secret = process.env.BETTER_AUTH_SECRET;
// const baseURL = process.env.BETTER_AUTH_URL;

if (!mongoUri) {
  throw new Error("Missing MONGODB_URI environment variable.");
}

if (!secret) {
  throw new Error("Missing BETTER_AUTH_SECRET environment variable.");
}

if (!baseURL) {
  throw new Error("Missing BETTER_AUTH_URL environment variable.");
}

export const mongoClient = new MongoClient(mongoUri);
export const database = mongoClient.db("booknok");

export const auth = betterAuth({
  baseURL,
  secret,
  database: mongodbAdapter(database, { client: mongoClient }),
  user: {
    modelName: "user",
    additionalFields: {
      phoneNumber: { type: "string", required: false, input: true },
      address: { type: "string", required: false, input: true },
    },
  },
  emailAndPassword: {
    enabled: true,
  },
});
