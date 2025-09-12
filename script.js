import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import nodemailer from "nodemailer";
import Todo from "./models/todo.js"; 

dotenv.config();
const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());


const Mongo_URL = process.env.MONGO_URL 
// const Mongo_URL =  "mongodb://localhost:27017/todo";
mongoose
  .connect(Mongo_URL)
  .then(() => console.log(" Connected to MongoDB"))
  .catch((err) => console.error(" MongoDB connection error:", err));

const userSchema = new mongoose.Schema({
  username: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  isVerified: { type: Boolean, default: false },
});

const Info = mongoose.model("Info", userSchema);

const JWT_SECRET = process.env.JWT_SECRET || "fallback_secret";

// Nodemailer transporter 
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS, 
  },
});


function generateOtp() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}


const otpStore = {};

setInterval(() => {
  const now = Date.now();
  for (const email of Object.keys(otpStore)) {
    if (otpStore[email].expiresAt < now) delete otpStore[email];
  }
}, 10 * 60 * 1000);


app.get("/", (req, res) => res.send(" Server is running!"));

app.post("/signup", async (req, res) => {
  try {
    const { username, email, password } = req.body;
    if (!username || !email || !password)
      return res.status(400).json({ msg: "username, email and password are required" });

    const exist = await Info.findOne({ email });
    if (exist) return res.status(400).json({ msg: "Email already registered" });

    const otp = generateOtp();
    otpStore[email] = {
      purpose: "signup",
      username,
      email,
      password, 
      otp,
      expiresAt: Date.now() + 5 * 60 * 1000, 
    };

    await transporter.sendMail({
      from: `"Todo App" <${process.env.EMAIL_USER}>`,
      to: email,
      subject: "Verify your email - OTP",
      text: `Your verification code is ${otp}. It expires in 5 minutes.`,
    });

    return res.json({ msg: "OTP sent to email" });
  } catch (err) {
    console.error("Signup error:", err);
    return res.status(500).json({ msg: "Server error in signup" });
  }
});

app.post("/forgot-password", async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ msg: "Email required" });

    const user = await Info.findOne({ email });
    if (!user) return res.status(404).json({ msg: "Email not registered" });

    const otp = generateOtp();
    otpStore[email] = {
      purpose: "reset",
      otp,
      expiresAt: Date.now() + 5 * 60 * 1000, // 5 minutes
    };

    await transporter.sendMail({
      from: `"Todo App" <${process.env.EMAIL_USER}>`,
      to: email,
      subject: "Password reset OTP",
      text: `Your password reset OTP is ${otp}. It expires in 5 minutes.`,
    });

    return res.json({ msg: "OTP sent to email for password reset" });
  } catch (err) {
    console.error("Forgot-password error:", err);
    return res.status(500).json({ msg: "Server error in forgot-password" });
  }
});


app.post("/verify-otp", async (req, res) => {
  try {
    const { email, otp, purpose } = req.body;
    if (!email || !otp || !purpose) return res.status(400).json({ msg: "Missing fields" });

    const record = otpStore[email];
    if (!record) return res.status(400).json({ msg: "No OTP found. Request a new one." });
    if (record.purpose !== purpose) return res.status(400).json({ msg: "Purpose mismatch" });
    if (Date.now() > record.expiresAt) {
      delete otpStore[email];
      return res.status(400).json({ msg: "OTP expired. Request again." });
    }
    if (record.otp !== otp) return res.status(400).json({ msg: "Invalid OTP" });

    if (purpose === "signup") {
      const { username, password: rawPassword } = record;

      const exists = await Info.findOne({ email });
      if (exists) {
        delete otpStore[email];
        return res.status(400).json({ msg: "Email already registered" });
      }

      const salt = await bcrypt.genSalt(10);
      const hashed = await bcrypt.hash(rawPassword, salt);

      const user = new Info({ username, email, password: hashed, isVerified: true });
      await user.save();

      delete otpStore[email];
      return res.json({ msg: "Signup verified and account created" });
    }

    if (purpose === "reset") {
      record.verified = true;
      return res.json({ msg: "OTP verified for password reset" });
    }

    return res.status(400).json({ msg: "Unknown purpose" });
  } catch (err) {
    console.error("Verify-OTP error:", err);
    return res.status(500).json({ msg: "Server error verifying OTP" });
  }
});


app.post("/reset-password", async (req, res) => {
  try {
    const { email, newPassword } = req.body;
    if (!email || !newPassword) return res.status(400).json({ msg: "Email and newPassword required" });

    const record = otpStore[email];
    if (!record || record.purpose !== "reset" || !record.verified) {
      return res.status(403).json({ msg: "OTP not verified for this email" });
    }

    const user = await Info.findOne({ email });
    if (!user) return res.status(404).json({ msg: "User not found" });

    const salt = await bcrypt.genSalt(10);
    user.password = await bcrypt.hash(newPassword, salt);
    await user.save();

    // cleanup
    delete otpStore[email];

    return res.json({ msg: "Password reset successful" });
  } catch (err) {
    console.error("Reset-password error:", err);
    return res.status(500).json({ msg: "Server error resetting password" });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ msg: "Email and password required" });

    const user = await Info.findOne({ email });
    if (!user) return res.status(400).json({ msg: "Incorrect email or password" });

    if (!user.isVerified) return res.status(403).json({ msg: "Email not verified. Please verify your account." });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ msg: "Incorrect email or password" });

    const token = jwt.sign({ id: user._id }, JWT_SECRET, );

    return res.json({
      msg: "Login successful",
      token,
      user: { id: user._id.toString(), username: user.username, email: user.email },
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ msg: "Server error during login" });
  }
});

app.get("/profile", async (req, res) => {
  try {
    const token = req.headers["authorization"];
    if (!token) return res.status(401).json({ msg: "No token provided" });

    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await Info.findById(decoded.id).select("-password");
    if (!user) return res.status(404).json({ msg: "User not found" });

    return res.json(user);
  } catch (err) {
    console.error("Profile error:", err);
    return res.status(401).json({ msg: "Invalid or expired token" });
  }
});

app.get("/todos", async (req, res) => {
  try {
    const token = req.headers.authorization;
    if (!token) return res.status(401).json({ msg: "No token provided" });

    const decoded = jwt.verify(token, JWT_SECRET);
    const todos = await Todo.find({ userId: decoded.id }).sort({ createdAt: -1 });
    return res.json(todos);
  } catch (err) {
    console.error("Get todos error:", err);
    return res.status(401).json({ msg: "Invalid or expired token" });
  }
});

app.post("/todos", async (req, res) => {
  try {
    const token = req.headers.authorization;
    if (!token) return res.status(401).json({ msg: "No token provided" });

    const decoded = jwt.verify(token, JWT_SECRET);
    const { todo } = req.body;
    if (!todo || todo.trim().length < 1) return res.status(400).json({ msg: "Todo cannot be empty" });

    const newTodo = new Todo({ userId: decoded.id, todo });
    await newTodo.save();

  
    return res.json(newTodo);
  } catch (err) {
    console.error("Post todo error:", err);
    return res.status(500).json({ msg: "Server error" });
  }
});

app.put("/todos/:id", async (req, res) => {
  try {
    const token = req.headers.authorization;
    if (!token) return res.status(401).json({ msg: "No token provided" });

    const decoded = jwt.verify(token, JWT_SECRET);
    const { todo, isCompleted } = req.body;

    const updated = await Todo.findOneAndUpdate(
      { _id: req.params.id, userId: decoded.id },
      { todo, isCompleted },
      { new: true }
    );

    return res.json(updated);
  } catch (err) {
    console.error("Put todo error:", err);
    return res.status(500).json({ msg: "Server error" });
  }
});

app.delete("/todos/:id", async (req, res) => {
  try {
    const token = req.headers.authorization;
    if (!token) return res.status(401).json({ msg: "No token provided" });

    const decoded = jwt.verify(token, JWT_SECRET);
    await Todo.findOneAndDelete({ _id: req.params.id, userId: decoded.id });

    return res.json({ msg: "Deleted successfully" });
  } catch (err) {
    console.error("Delete todo error:", err);
    return res.status(500).json({ msg: "Server error" });
  }
});

app.listen(PORT, () => {
  console.log(` Server running at http://localhost:${PORT}`);
});
