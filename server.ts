import express from "express";
import { createServer as createViteServer } from "vite";
import cors from "cors";
import morgan from "morgan";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import Database from "better-sqlite3";
import { GoogleGenAI } from "@google/genai";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const db = new Database("rozgaarai.db");
const JWT_SECRET = process.env.JWT_SECRET || "rozgaar-secret-key-2026";

// Initialize Database
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT DEFAULT 'user',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS resumes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    data TEXT NOT NULL,
    template TEXT DEFAULT 'modern',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS portfolios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    slug TEXT UNIQUE NOT NULL,
    theme TEXT DEFAULT 'professional',
    data TEXT NOT NULL,
    views INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );
`);

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(cors());
  app.use(express.json());
  app.use(morgan("dev"));

  // Auth Middleware
  const authenticateToken = (req: any, res: any, next: any) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.sendStatus(401);

    jwt.verify(token, JWT_SECRET, (err: any, user: any) => {
      if (err) return res.sendStatus(403);
      req.user = user;
      next();
    });
  };

  // --- API Routes ---

  // Auth
  app.post("/api/auth/register", async (req, res) => {
    const { name, email, password } = req.body;
    try {
      const hashedPassword = await bcrypt.hash(password, 10);
      const stmt = db.prepare("INSERT INTO users (name, email, password) VALUES (?, ?, ?)");
      const result = stmt.run(name, email, hashedPassword);
      const token = jwt.sign({ id: result.lastInsertRowid, email, name }, JWT_SECRET);
      res.status(201).json({ token, user: { id: result.lastInsertRowid, name, email } });
    } catch (error: any) {
      if (error.code === 'SQLITE_CONSTRAINT') {
        return res.status(400).json({ error: "Email already exists" });
      }
      res.status(500).json({ error: "Registration failed" });
    }
  });

  app.post("/api/auth/login", async (req, res) => {
    const { email, password } = req.body;
    const user: any = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: "Invalid credentials" });
    }
    const token = jwt.sign({ id: user.id, email: user.email, name: user.name }, JWT_SECRET);
    res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
  });

  // Resumes
  app.get("/api/resumes", authenticateToken, (req: any, res) => {
    const resumes = db.prepare("SELECT * FROM resumes WHERE user_id = ? ORDER BY updated_at DESC").all(req.user.id);
    res.json(resumes.map((r: any) => ({ ...r, data: JSON.parse(r.data) })));
  });

  app.get("/api/resumes/:id", authenticateToken, (req: any, res) => {
    const resume: any = db.prepare("SELECT * FROM resumes WHERE id = ? AND user_id = ?").get(req.params.id, req.user.id);
    if (!resume) return res.status(404).json({ error: "Resume not found" });
    resume.data = JSON.parse(resume.data);
    res.json(resume);
  });

  app.post("/api/resumes", authenticateToken, (req: any, res) => {
    const { title, data, template } = req.body;
    const stmt = db.prepare("INSERT INTO resumes (user_id, title, data, template) VALUES (?, ?, ?, ?)");
    const result = stmt.run(req.user.id, title, JSON.stringify(data), template || 'modern');
    res.status(201).json({ id: result.lastInsertRowid });
  });

  app.put("/api/resumes/:id", authenticateToken, (req: any, res) => {
    const { title, data, template } = req.body;
    const stmt = db.prepare("UPDATE resumes SET title = ?, data = ?, template = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?");
    stmt.run(title, JSON.stringify(data), template, req.params.id, req.user.id);
    res.json({ success: true });
  });

  app.delete("/api/resumes/:id", authenticateToken, (req: any, res) => {
    try {
      const resumeId = parseInt(req.params.id);
      const userId = req.user.id;
      const result = db.prepare("DELETE FROM resumes WHERE id = ? AND user_id = ?").run(resumeId, userId);
      
      if (result.changes === 0) {
        return res.status(404).json({ error: "Resume not found or unauthorized" });
      }
      
      res.json({ success: true });
    } catch (error) {
      console.error("Delete error:", error);
      res.status(500).json({ error: "Failed to delete resume" });
    }
  });

  // AI Enhancement (Gemini)
  app.post("/api/ai/improve-bullet", authenticateToken, async (req: any, res) => {
    const { bullet, context } = req.body;
    if (!process.env.GEMINI_API_KEY) return res.status(500).json({ error: "AI Key not configured" });

    try {
      const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
      const model = ai.models.generateContent({
        model: "gemini-2.0-flash-exp",
        contents: `Improve this resume bullet point to be more professional and impact-oriented. 
        Context: ${context || 'General professional'}. 
        Bullet: ${bullet}.
        Return only the improved bullet point text.`
      });
      const response = await model;
      res.json({ improved: response.text });
    } catch (error) {
      res.status(500).json({ error: "AI processing failed" });
    }
  });

  // Portfolios
  app.get("/api/portfolios/me", authenticateToken, (req: any, res) => {
    const portfolio: any = db.prepare("SELECT * FROM portfolios WHERE user_id = ?").get(req.user.id);
    if (portfolio) portfolio.data = JSON.parse(portfolio.data);
    res.json(portfolio || null);
  });

  app.post("/api/portfolios", authenticateToken, (req: any, res) => {
    const { slug, data, theme } = req.body;
    try {
      const stmt = db.prepare("INSERT INTO portfolios (user_id, slug, data, theme) VALUES (?, ?, ?, ?)");
      stmt.run(req.user.id, slug, JSON.stringify(data), theme || 'professional');
      res.status(201).json({ success: true });
    } catch (error) {
      res.status(400).json({ error: "Slug already taken" });
    }
  });

  app.get("/api/portfolios/:slug", (req, res) => {
    const portfolio: any = db.prepare("SELECT * FROM portfolios WHERE slug = ?").get(req.params.slug);
    if (!portfolio) return res.status(404).json({ error: "Portfolio not found" });
    
    db.prepare("UPDATE portfolios SET views = views + 1 WHERE id = ?").run(portfolio.id);
    portfolio.data = JSON.parse(portfolio.data);
    res.json(portfolio);
  });

  // Admin Stats
  app.get("/api/admin/stats", authenticateToken, (req: any, res) => {
    // Basic role check (simplified)
    const user: any = db.prepare("SELECT role FROM users WHERE id = ?").get(req.user.id);
    if (user.role !== 'admin') return res.sendStatus(403);

    const totalUsers = db.prepare("SELECT COUNT(*) as count FROM users").get();
    const totalResumes = db.prepare("SELECT COUNT(*) as count FROM resumes").get();
    const totalPortfolios = db.prepare("SELECT COUNT(*) as count FROM portfolios").get();
    
    res.json({ totalUsers, totalResumes, totalPortfolios });
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(__dirname, "dist")));
    app.get("*", (req, res) => {
      res.sendFile(path.join(__dirname, "dist", "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
