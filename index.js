import dotenv from "dotenv";
dotenv.config();
import express from "express";
import cors from "cors";
import { MongoClient, ServerApiVersion, ObjectId } from "mongodb";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import cookieParser from "cookie-parser";
import { OAuth2Client } from "google-auth-library";
import crypto from "crypto";

const PORT = process.env.PORT || 5000;
const ACCESS_SECRET = process.env.ACCESS_TOKEN_SECRET;
const REFRESH_SECRET = process.env.REFRESH_TOKEN_SECRET;
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID;
const MONGODB_URI = process.env.MONGODB_URI;
const FRONTEND_URL = process.env.FRONTEND_URL;
const ACCESS_TOKEN_EXPIRES_IN = process.env.ACCESS_TOKEN_EXPIRES_IN || "15m";
const REFRESH_TOKEN_EXPIRES_IN = process.env.REFRESH_TOKEN_EXPIRES_IN || "7d";
const DEFAULT_AVATAR = process.env.DEFAULT_AVATAR;
const app = express();

// Middleware
app.use(
  cors({
    origin: "http://localhost:3000",
    credentials: true,
  })
);
app.use(express.json());
app.use(cookieParser());

// DB placeholders (will be initialized in run())
let client;
let db;
let userCollection;
let productCollection;
let orderCollection;

const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

/* -----------------------
   Helpers & token utils
   ----------------------- */
function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

async function hashPassword(password) {
  return bcrypt.hash(password, 10);
}
async function verifyPassword(password, hash) {
  return bcrypt.compare(password, hash);
}
function generateAccessToken(payload) {
  //   console.log(payload);
  return jwt.sign(payload, ACCESS_SECRET, {
    expiresIn: ACCESS_TOKEN_EXPIRES_IN,
  });
}
function generateRefreshToken(payload) {
  //   console.log(payload);
  return jwt.sign(payload, REFRESH_SECRET, {
    expiresIn: REFRESH_TOKEN_EXPIRES_IN,
  });
}

function verifyAccessToken(token) {
  return jwt.verify(token, ACCESS_SECRET);
}
function verifyRefreshToken(token) {
  return jwt.verify(token, REFRESH_SECRET);
}

async function saveRefreshToken(userId, refreshToken) {
  //   console.log("saveRefreshToken", userId, refreshToken);
  const hashed = hashToken(refreshToken);
  //   console.log("hashed", hashed);
  const decoded = jwt.decode(refreshToken);
  //   console.log("decoded", decoded);
  const expiresAt =
    decoded && decoded.exp
      ? new Date(decoded.exp * 1000)
      : new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

  await userCollection.updateOne(
    { _id: userId },
    { $set: { refreshToken: hashed, refreshTokenExpiresAt: expiresAt } }
  );
}

/* -----------------------
   Auth middleware
   ----------------------- */
// expects Authorization: Bearer <token>
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Access token required" });

  jwt.verify(token, ACCESS_SECRET, (err, payload) => {
    if (err) {
      if (err.name === "TokenExpiredError") {
        return res
          .status(401)
          .json({ message: "Access token expired", code: "ACCESS_EXPIRED" });
      }
      return res.status(401).json({ message: "Invalid access token" });
    }
    req.user = payload; // payload typically: { id, role, email }
    next();
  });
}

function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    const role = req.user && req.user.role;
    if (!role) return res.status(401).json({ message: "Role not present" });
    if (!allowedRoles.includes(role))
      return res.status(403).json({ message: "Forbidden: insufficient role" });
    next();
  };
}

async function run() {
  try {
    // Create a MongoClient with a MongoClientOptions object to set the Stable API version
    client = new MongoClient(MONGODB_URI, {
      serverApi: {
        version: ServerApiVersion.v1,
        strict: true,
        deprecationErrors: true,
      },
    });
    db = client.db("neomart");
    userCollection = db.collection("users");
    productCollection = db.collection("products");
    orderCollection = db.collection("orders");

    // ensure unique email index
    await userCollection
      .createIndex({ email: 1 }, { unique: true })
      .catch(() => {});

    // Health
    app.get("/", (req, res) => res.send("Server is running"));

    app.post("/products", async (req, res) => {
      try {
        const product = req.body;
        // console.log(product)
        const result = await productCollection.insertOne(product);
        res.send({ message: "Product Added Successfully" });
      } catch (error) {
        res.send({ message: error.message });
      }
    });

    /* -----------------------
     Register (credentials)
     ----------------------- */
    app.post("/register", async (req, res) => {
      try {
        const { name, email, password, provider = "credentials" } = req.body;
        if (!email) return res.status(400).json({ message: "Email required" });
        const normalizedEmail = email.toLowerCase();

        const existingUser = await userCollection.findOne({
          email: normalizedEmail,
        });
        if (existingUser)
          return res.status(400).json({ message: "User already exists" });

        const hashedPassword = password ? await hashPassword(password) : null;
        const userData = {
          name: name || "",
          email: normalizedEmail,
          password: hashedPassword,
          role: "user",
          avatar: DEFAULT_AVATAR,
          provider,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          lastLogin: new Date().toISOString(),
        };

        const insert = await userCollection.insertOne(userData);
        const insertedUser = await userCollection.findOne({
          _id: insert.insertedId,
        });
        const safeUser = {
          id: insertedUser._id,
          name: insertedUser.name,
          email: insertedUser.email,
          role: insertedUser.role,
        };

        return res.status(201).json({ user: safeUser });
      } catch (err) {
        console.error("Register error:", err);
        return res.status(500).json({ message: "Server error" });
      }
    });

    /* -----------------------
     Login (credentials)
     ----------------------- */
    app.post("/login", async (req, res) => {
      try {
        const { email, password } = req.body;
        // console.log(email, password);
        if (!email || !password)
          return res
            .status(400)
            .json({ message: "Email and password required" });

        const normalizedEmail = email.toLowerCase();
        const user = await userCollection.findOne({ email: normalizedEmail });
        // console.log(user);
        if (!user)
          return res.status(401).json({ message: "Register first" });

        if (!user.password)
          return res.status(400).json({
            message: "Please sign in with your provider (e.g., Google)",
          });

        const isPasswordValid = await verifyPassword(password, user.password);
        // console.log(isPasswordValid);
        if (!isPasswordValid)
          return res.status(401).json({ message: "Invalid email or password" });

        // update last login
        await userCollection.updateOne(
          { _id: user._id },
          {
            $set: {
              lastLogin: new Date().toISOString(),
              updatedAt: new Date().toISOString(),
            },
          }
        );

        const payload = {
          id: user._id.toString(),
          role: user.role || "user",
          email: user.email,
        };
        // console.log(payload);
        const accessToken = generateAccessToken(payload);
        // console.log("accessToken",accessToken);
        const refreshToken = generateRefreshToken({ id: user._id.toString() });
        // console.log("refreshToken",refreshToken);

        await saveRefreshToken(user._id, refreshToken);
        // console.log("refreshToken saved");

        // set HttpOnly cookie for refresh token
        const decoded = jwt.decode(refreshToken) || {};
        const maxAge = decoded.exp
          ? decoded.exp * 1000 - Date.now()
          : 7 * 24 * 60 * 60 * 1000;
        const isProd = process.env.NODE_ENV === "production";
        res.cookie("refreshToken", refreshToken, {
          httpOnly: true,
          secure: isProd,
          sameSite: "lax",
          path: "/",
          maxAge,
        });

        const safeUser = {
          id: user._id,
          name: user.name,
          email: user.email,
          role: user.role,
          avatar: user.avatar,
        };
        return res.status(200).json({ accessToken, user: safeUser });
      } catch (err) {
        console.error("Login error:", err);
        return res.status(500).json({ message: "Server error" });
      }
    });

    /* -----------------------
     Refresh token endpoint (rotate)
     ----------------------- */
    app.post("/token", async (req, res) => {
      try {
        const token = req.cookies.refreshToken;
        if (!token)
          return res
            .status(401)
            .json({ message: "Refresh token not provided" });

        let payload;
        try {
          payload = verifyRefreshToken(token);
        } catch (err) {
          return res
            .status(401)
            .json({ message: "Invalid or expired refresh token" });
        }

        const userId = payload.id;
        const user = await userCollection.findOne({
          _id: new ObjectId(userId),
        });
        if (!user || !user.refreshToken)
          return res.status(401).json({ message: "Refresh token revoked" });

        const hashed = hashToken(token);
        if (user.refreshToken !== hashed) {
          // possible reuse — revoke server-side
          await userCollection.updateOne(
            { _id: user._id },
            { $unset: { refreshToken: "", refreshTokenExpiresAt: "" } }
          );
          return res.status(401).json({ message: "Refresh token invalid" });
        }

        // rotate: issue new access token + new refresh token
        const accessToken = generateAccessToken({
          id: user._id.toString(),
          role: user.role || "user",
          email: user.email,
        });
        const newRefreshToken = generateRefreshToken({
          id: user._id.toString(),
        });

        await saveRefreshToken(user._id, newRefreshToken);

        const decoded = jwt.decode(newRefreshToken) || {};
        const maxAge = decoded.exp
          ? decoded.exp * 1000 - Date.now()
          : 7 * 24 * 60 * 60 * 1000;
        const isProd = process.env.NODE_ENV === "production";
        res.cookie("refreshToken", newRefreshToken, {
          httpOnly: true,
          secure: isProd,
          sameSite: "lax",
          path: "/",
          maxAge,
        });

        return res.status(200).json({ accessToken });
      } catch (err) {
        console.error("Token refresh error:", err);
        return res.status(500).json({ message: "Server error" });
      }
    });

    /* -----------------------
     Logout (revoke)
     ----------------------- */
    app.post("/logout", async (req, res) => {
      try {
        // Prefer cookie, but accept token in body for edge cases
        const token = req.cookies.refreshToken || req.body.refreshToken;
        if (token) {
          try {
            const payload = verifyRefreshToken(token);
            if (payload && payload.id) {
              await userCollection.updateOne(
                { _id: new ObjectId(payload.id) },
                { $unset: { refreshToken: "", refreshTokenExpiresAt: "" } }
              );
            }
          } catch (err) {
            // ignore invalid token; still clear cookie
          }
        }

        const isProd = process.env.NODE_ENV === "production";
        res.clearCookie("refreshToken", {
          httpOnly: true,
          secure: isProd,
          sameSite: "lax",
          path: "/",
        });
        return res.status(200).json({ message: "Logged out successfully" });
      } catch (err) {
        console.error("Logout error:", err);
        return res.status(500).json({ message: "Server error" });
      }
    });

    /* -----------------------
   Google OAuth Login
   ----------------------- */
    app.post("/google-login", async (req, res) => {
      try {
        const { credential } = req.body; // frontend sends Google ID token
        if (!credential) {
          return res.status(400).json({ message: "Missing Google credential" });
        }

        // Verify Google token
        const ticket = await googleClient.verifyIdToken({
          idToken: credential,
          audience: GOOGLE_CLIENT_ID,
        });
        const payload = ticket.getPayload();
        if (!payload)
          return res.status(401).json({ message: "Invalid Google token" });

        const email = payload.email.toLowerCase();
        let user = await userCollection.findOne({ email });
        // console.log(payload);
        if (!user) {
          // First time login → create new account
          const newUser = {
            name: payload.name || "",
            email,
            password: null,
            role: "user",
            avatar: payload.picture || DEFAULT_AVATAR,
            provider: "google",
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
            lastLogin: new Date().toISOString(),
          };
          const insert = await userCollection.insertOne(newUser);
          user = await userCollection.findOne({ _id: insert.insertedId });
        } else {
          // Update last login
          await userCollection.updateOne(
            { _id: user._id },
            { $set: { lastLogin: new Date().toISOString() } }
          );
        }

        // Issue tokens
        const tokenPayload = {
          id: user._id.toString(),
          role: user.role,
          email: user.email,
        };
        const accessToken = generateAccessToken(tokenPayload);
        const refreshToken = generateRefreshToken({ id: user._id.toString() });

        await saveRefreshToken(user._id, refreshToken);

        // Set HttpOnly cookie
        const decoded = jwt.decode(refreshToken) || {};
        const maxAge = decoded.exp
          ? decoded.exp * 1000 - Date.now()
          : 7 * 24 * 60 * 60 * 1000;
        const isProd = process.env.NODE_ENV === "production";
        res.cookie("refreshToken", refreshToken, {
          httpOnly: true,
          secure: isProd,
          sameSite: "lax",
          path: "/",
          maxAge,
        });

        const safeUser = {
          id: user._id,
          name: user.name,
          email: user.email,
          role: user.role,
          avatar: user.avatar,
        };

        return res.status(200).json({ accessToken, user: safeUser });
      } catch (err) {
        console.error("Google login error:", err);
        return res.status(500).json({ message: "Server error" });
      }
    });

    /* -----------------------
     Current user
     ----------------------- */
    app.get("/current-user", authenticateToken, async (req, res) => {
      try {
        const user = await userCollection.findOne({
          _id: new ObjectId(req.user.id),
        });
        return res.json({ user });
      } catch (err) {
        console.error("Current user error:", err);
        return res.status(500).json({ message: "Server error" });
      }
    });

    /* -----------------------
     Sample protected routes
     ----------------------- */
    app.get("/profile", authenticateToken, async (req, res) => {
      try {
        const user = await userCollection.findOne(
          { _id: new ObjectId(req.user.id) },
          { projection: { password: 0, refreshToken: 0 } }
        );
        if (!user) return res.status(404).json({ message: "User not found" });
        return res.json({ user });
      } catch (err) {
        console.error("Profile error:", err);
        return res.status(500).json({ message: "Server error" });
      }
    });

    app.get(
      "/admin-only",
      authenticateToken,
      authorizeRoles("admin"),
      (req, res) => {
        return res.json({ message: "admin access granted" });
      }
    );

    app.get(
      "/user-only",
      authenticateToken,
      authorizeRoles("user", "admin"),
      (req, res) => {
        return res.json({ message: "user (or admin) access granted" });
      }
    );

    // Send a ping to confirm a successful connection
    await client.db("admin").command({ ping: 1 });
    console.log(
      "Pinged your deployment. You successfully connected to MongoDB!"
    );
  } finally {
    // Server is running on port
    app.listen(PORT, () => {
      console.log(`Server is running on port ${PORT}`);
    });
  }
}
run().catch((err) => {
  console.error("Fatal error during startup:", err);
  process.exit(1);
});
