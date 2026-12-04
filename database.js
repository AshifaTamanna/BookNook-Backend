import "dotenv/config";
import { MongoClient } from "mongodb";

let mongoClient;
let databasePromise;

export function connectDatabase() {
  const mongoUri = process.env.MONGODB_URI;
  if (!mongoUri) {
    return Promise.reject(new Error("Missing MONGODB_URI environment variable."));
  }

  if (!mongoClient) {
    mongoClient = new MongoClient(mongoUri);
  }

  if (!databasePromise) {
    databasePromise = mongoClient
      .connect()
      .then(() => mongoClient.db("booknok"))
      .catch((error) => {
        databasePromise = undefined;
        mongoClient = undefined;
        throw error;
      });
  }

  return databasePromise;
}
