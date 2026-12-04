import "dotenv/config";
import { MongoClient } from "mongodb";

const mongoUri = process.env.MONGODB_URI;

if (!mongoUri) {
  throw new Error("Missing MONGODB_URI environment variable.");
}

export const mongoClient = new MongoClient(mongoUri);
export const database = mongoClient.db("booknok");
