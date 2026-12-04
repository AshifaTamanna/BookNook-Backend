import "dotenv/config";
import cors from "cors";
import express from "express";
import { createRemoteJWKSet, errors as joseErrors, jwtVerify } from "jose";
import { ObjectId } from "mongodb";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { connectDatabase } from "./database.js";

const app = express();
const port = Number(process.env.PORT ?? 8000);
const frontendOrigin =
  process.env.FRONTEND_URL ?? process.env.BETTER_AUTH_URL ?? "http://localhost:3000";
let JWKS;
const categories = new Set(["Fiction", "Science", "History", "Kids", "Others"]);
const maxImageBytes = 5 * 1024 * 1024;
let database;
let databaseInitialization;
const invalidTokenErrorCodes = new Set([
  "ERR_JOSE_ALG_NOT_ALLOWED",
  "ERR_JOSE_NOT_SUPPORTED",
  "ERR_JWS_INVALID",
  "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
  "ERR_JWT_CLAIM_VALIDATION_FAILED",
  "ERR_JWT_EXPIRED",
  "ERR_JWT_INVALID",
  "ERR_JWKS_NO_MATCHING_KEY",
]);

app.use(cors({ origin: frontendOrigin, credentials: true }));
app.use(express.json({ limit: "8mb" }));

app.get("/", (req, res) => {
  res.status(200).json({
    success: true,
    message: "BookNook API is running!",
  });
});

function getAuthConfiguration() {
  const authIssuerUrl = process.env.CLIENT_URL ?? process.env.BETTER_AUTH_URL;
  if (!authIssuerUrl) {
    throw new Error("Missing CLIENT_URL or BETTER_AUTH_URL environment variable.");
  }

  let issuer;
  try {
    const issuerUrl = new URL(authIssuerUrl);
    if (!["http:", "https:"].includes(issuerUrl.protocol)) {
      throw new Error("Unsupported issuer protocol.");
    }
    issuer = issuerUrl.origin;
  } catch {
    throw new Error("CLIENT_URL or BETTER_AUTH_URL must be a valid HTTP(S) URL.");
  }

  JWKS ??= createRemoteJWKSet(new URL("/api/auth/jwks", issuer));
  return { issuer, JWKS };
}

async function initializeDatabase(request, response, next) {
  try {
    if (!databaseInitialization) {
      databaseInitialization = (async () => {
        const connectedDatabase = await connectDatabase();
        await connectedDatabase.collection("books").createIndex({ "addedBy.email": 1 });
        await connectedDatabase.collection("books").updateMany(
          { availableCopies: { $exists: false } },
          { $set: { availableCopies: 1 } },
        );
        await connectedDatabase.collection("borrows").createIndex({ userEmail: 1 });
        await connectedDatabase.collection("borrows").createIndex(
          { bookId: 1, userEmail: 1 },
          { unique: true },
        );
        database = connectedDatabase;
      })().catch((error) => {
        databaseInitialization = undefined;
        throw error;
      });
    }
    await databaseInitialization;
    return next();
  } catch (error) {
    return next(error);
  }
}

app.use(["/books", "/borrows", "/profile"], initializeDatabase);

function httpError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function serializeBook(book) {
  return {
    ...book,
    _id: book._id.toString(),
    availableCopies: book.availableCopies ?? 1,
  };
}

function serializeBorrow(borrow) {
  return {
    ...borrow,
    _id: borrow._id.toString(),
    bookId: borrow.bookId.toString(),
  };
}

function parseId(id) {
  if (!ObjectId.isValid(id)) {
    throw httpError(400, "Invalid ID.");
  }
  return new ObjectId(id);
}

async function verifyToken(request, response, next) {
  const [scheme, token, extra] = request.headers.authorization?.trim().split(/\s+/) ?? [];
  if (scheme?.toLowerCase() !== "bearer" || !token || extra) {
    return response.status(401).json({ message: "Please sign in first." });
  }

  try {
    const { issuer, JWKS } = getAuthConfiguration();
    const { payload } = await jwtVerify(token, JWKS, {
      issuer,
      audience: issuer,
    });
    if (
      typeof payload.sub !== "string" ||
      typeof payload.name !== "string" ||
      typeof payload.email !== "string"
    ) {
      return response.status(401).json({ message: "Please sign in first." });
    }

    request.authUser = {
      id: payload.sub,
      name: payload.name,
      email: payload.email,
    };
    return next();
  } catch (error) {
    if (
      error instanceof joseErrors.JOSEError &&
      invalidTokenErrorCodes.has(error.code)
    ) {
      return response.status(401).json({ message: "Please sign in first." });
    }
    return next(error);
  }
}

function optionalAuth(request, response, next) {
  if (request.query.mine === "true" || request.headers.authorization) {
    return verifyToken(request, response, next);
  }
  return next();
}

function validateBookFields(body = {}) {
  const title = typeof body.title === "string" ? body.title.trim() : "";
  const author = typeof body.author === "string" ? body.author.trim() : "";
  const category = typeof body.category === "string" ? body.category : "";
  const description =
    typeof body.description === "string" ? body.description.trim() : "";

  if (!title || !author || !description || !categories.has(category)) {
    throw httpError(400, "Enter a title, author, valid category, and description.");
  }

  return { title, author, category, description };
}

function validateAvailableCopies(value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw httpError(400, "Enter a whole number of copies greater than zero.");
  }
  return value;
}

function validateAdditionalCopies(value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw httpError(400, "Enter zero or a whole number of copies to add.");
  }
  return value;
}

async function uploadBookImage(imageData, imageType) {
  const apiKey = process.env.IMGBB_API_KEY;
  if (!apiKey) {
    throw httpError(
      503,
      "Add IMGBB_API_KEY to booknok-Backend/.env and restart the API.",
    );
  }

  if (
    typeof imageData !== "string" ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(imageData) ||
    !["image/jpeg", "image/png", "image/webp"].includes(imageType)
  ) {
    throw httpError(400, "Choose a valid PNG, JPG, or WebP image.");
  }

  const imageSize = Buffer.byteLength(imageData, "base64");
  if (imageSize === 0 || imageSize > maxImageBytes) {
    throw httpError(400, "Images must be 5 MB or smaller.");
  }

  const body = new FormData();
  body.append("image", imageData);

  let response;
  try {
    response = await fetch(
      `https://api.imgbb.com/1/upload?key=${encodeURIComponent(apiKey)}`,
      { method: "POST", body },
    );
  } catch {
    throw httpError(502, "Could not reach the image hosting service.");
  }

  const result = await response.json().catch(() => null);
  if (!response.ok || !result?.success || !result?.data?.display_url) {
    throw httpError(502, "Image upload failed. Check the ImgBB API key.");
  }

  return result.data.display_url;
}

app.get("/books", optionalAuth, async (request, response, next) => {
  try {
    let filter = {};
    if (request.query.mine === "true") {
      if (!request.authUser) {
        return response.status(401).json({ message: "Please sign in first." });
      }
      filter = { "addedBy.email": request.authUser.email };
    }

    const books = await database
      .collection("books")
      .find(filter)
      .sort({ addedAt: -1 })
      .toArray();
    return response.json(books.map(serializeBook));
  } catch (error) {
    return next(error);
  }
});

app.get("/books/:id", verifyToken, async (request, response, next) => {
  try {
    const book = await database
      .collection("books")
      .findOne({ _id: parseId(request.params.id) });
    if (!book) {
      return response.status(404).json({ message: "Book not found." });
    }

    const ownerEmail = book.addedBy?.email;
    if (typeof ownerEmail === "string") {
      const owner = await database.collection("user").findOne(
        { email: ownerEmail },
        { projection: { name: 1 } },
      );
      if (typeof owner?.name === "string") {
        book.addedBy = { ...book.addedBy, name: owner.name };
      }
    }

    return response.json(serializeBook(book));
  } catch (error) {
    return next(error);
  }
});

app.post("/profile/image", verifyToken, async (request, response, next) => {
  try {
    const image = await uploadBookImage(
      request.body?.imageData,
      request.body?.imageType,
    );
    return response.json({ image });
  } catch (error) {
    return next(error);
  }
});

app.post("/books", verifyToken, async (request, response, next) => {
  try {
    const body = request.body ?? {};
    const fields = validateBookFields(body);
    const availableCopies = validateAvailableCopies(body.availableCopies ?? 1);
    const image = await uploadBookImage(
      body.imageData,
      body.imageType,
    );
    const book = {
      ...fields,
      availableCopies,
      image,
      addedBy: {
        name: request.authUser.name,
        email: request.authUser.email,
      },
      addedAt: new Date(),
    };
    const result = await database.collection("books").insertOne(book);
    return response.status(201).json(
      serializeBook({ ...book, _id: result.insertedId }),
    );
  } catch (error) {
    return next(error);
  }
});

app.patch("/books/:id", verifyToken, async (request, response, next) => {
  try {
    const _id = parseId(request.params.id);
    const body = request.body ?? {};
    const collection = database.collection("books");
    const existing = await collection.findOne({
      _id,
      "addedBy.email": request.authUser.email,
    });
    if (!existing) {
      return response.status(404).json({ message: "Book not found." });
    }

    const fields = validateBookFields(body);
    const additionalCopies = validateAdditionalCopies(
      body.additionalCopies ?? 0,
    );
    const image =
      body.imageData === undefined
        ? existing.image
        : await uploadBookImage(body.imageData, body.imageType);
    const update = { $set: { ...fields, image } };
    if (additionalCopies > 0) {
      update.$inc = { availableCopies: additionalCopies };
    }
    await collection.updateOne(
      { _id, "addedBy.email": request.authUser.email },
      update,
    );

    const updated = await collection.findOne({ _id });
    return response.json(serializeBook(updated));
  } catch (error) {
    return next(error);
  }
});

app.delete("/books/:id", verifyToken, async (request, response, next) => {
  try {
    const result = await database.collection("books").deleteOne({
      _id: parseId(request.params.id),
      "addedBy.email": request.authUser.email,
    });
    if (result.deletedCount === 0) {
      return response.status(404).json({ message: "Book not found." });
    }
    return response.status(200).json({ message: "Book deleted." });
  } catch (error) {
    return next(error);
  }
});

app.post("/borrows", verifyToken, async (request, response, next) => {
  try {
    const bookId = parseId(request.body?.bookId);
    const book = await database.collection("books").findOne({ _id: bookId });
    if (!book) {
      return response.status(404).json({ message: "Book not found." });
    }
    const ownerEmail = book.addedBy?.email;
    if (
      typeof ownerEmail === "string" &&
      ownerEmail.toLowerCase() === request.authUser.email.toLowerCase()
    ) {
      return response
        .status(403)
        .json({ message: "You cannot borrow your own book." });
    }

    const borrows = database.collection("borrows");
    const userEmail = request.authUser.email.toLowerCase();
    const existingBorrow = await borrows.findOne({
      bookId,
      userEmail,
    });
    if (existingBorrow) {
      return response.status(409).json({ message: "You already borrowed this book." });
    }

    const books = database.collection("books");
    const stockUpdate = await books.updateOne(
      { _id: bookId, availableCopies: { $gt: 0 } },
      { $inc: { availableCopies: -1 } },
    );
    if (stockUpdate.modifiedCount === 0) {
      return response.status(409).json({ message: "This book is not available." });
    }

    const borrowedAt = new Date();
    const returnDate = new Date(borrowedAt);
    returnDate.setDate(returnDate.getDate() + 14);
    const borrow = {
      bookId,
      bookTitle: book.title,
      bookImage: book.image,
      userEmail,
      borrowedAt,
      returnDate,
    };
    let result;
    try {
      result = await borrows.insertOne(borrow);
    } catch (error) {
      await books.updateOne({ _id: bookId }, { $inc: { availableCopies: 1 } });
      if (error?.code === 11000) {
        return response
          .status(409)
          .json({ message: "You already borrowed this book." });
      }
      return next(error);
    }
    return response.status(201).json(
      serializeBorrow({ ...borrow, _id: result.insertedId }),
    );
  } catch (error) {
    return next(error);
  }
});

app.get("/borrows", verifyToken, async (request, response, next) => {
  try {
    const borrows = await database
      .collection("borrows")
      .find({ userEmail: request.authUser.email.toLowerCase() })
      .sort({ borrowedAt: -1 })
      .toArray();
    return response.json(borrows.map(serializeBorrow));
  } catch (error) {
    return next(error);
  }
});

app.delete("/borrows/:id", verifyToken, async (request, response, next) => {
  try {
    const borrows = database.collection("borrows");
    const borrowFilter = {
      _id: parseId(request.params.id),
      userEmail: request.authUser.email.toLowerCase(),
    };
    const borrow = await borrows.findOne(borrowFilter);
    if (!borrow) {
      return response.status(404).json({ message: "Borrow record not found." });
    }

    const result = await borrows.deleteOne(borrowFilter);
    if (result.deletedCount === 0) {
      return response.status(404).json({ message: "Borrow record not found." });
    }

    try {
      await database
        .collection("books")
        .updateOne({ _id: borrow.bookId }, { $inc: { availableCopies: 1 } });
    } catch (error) {
      try {
        await borrows.insertOne(borrow);
      } catch (restoreError) {
        console.error("Could not restore the borrow record after return failed:", restoreError);
        return next(restoreError);
      }
      return next(error);
    }
    return response.status(200).json({ message: "Book returned." });
  } catch (error) {
    return next(error);
  }
});

app.use((error, request, response, next) => {
  if (response.headersSent) {
    return next(error);
  }

  const status = Number.isInteger(error.status) ? error.status : 500;
  if (status === 500) {
    console.error("API request failed:", error.message);
  }
  return response.status(status).json({
    message: status === 500 ? "An unexpected server error occurred." : error.message,
  });
});

const isDirectExecution =
  process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution && process.env.VERCEL !== "1") {
  app.listen(port, () => {
    console.log(`BookNook API listening on port ${port}`);
  });
}

export default app;
