import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken"
import dotenv from "dotenv"
import Todo from "./models/todo.js";

const app = express();
const PORT = 3000;

app.use(cors());
app.use(express.json()); 
dotenv.config()

mongoose.connect(process.env.MONGO_URL).then(()=>console.log("connected to mongodb")).catch((err) => console.error("❌ MongoDB connection error:", err));

const userSchema = new mongoose.Schema({
    username:String,
    email:String,
    password:String,
  
})

const Info = mongoose.model("Info",userSchema)



const JWT_SECRET =  process.env.JWT_SECRET;

// Routes
app.get("/", (req, res) => {
  res.send("🚀 Hello from Express with ES Modules!");
});

app.post("/signup",async (req,res)=>{
  try{

    const {username,email,password} = req.body;
    
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    
    const exist = await Info.findOne({email})
    if(exist){
       return res.json({msg:"Email exist"})
    }
    else{
      const userinfo = new Info({username,email,password:hashedPassword})
      await userinfo.save()
    
      
      return res.json({msg:"Signup successfully"})
    }
  }catch(error){
     console.error(" Signup Error:", error.message);
    return res.status(500).json({ msg: "Server error, please try again later" });
  }
})




 


app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await Info.findOne({ email });
    if (!user) {
      return res.status(400).json({ msg: "Incorrect email" });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ msg: "Incorrect password" });
    }

    const token = jwt.sign(
      { id: user._id },
      process.env.JWT_SECRET || "fallback_secret",
     
    );

    return res.json({
      msg: "Login successful",
      token,
      user: {
        id: user._id.toString(),
        username: user.username,
        email: user.email,
      },
    });
  } catch (error) {
    console.error(" Login Error:", error.message);
    return res.status(500).json({ msg: "Server error, please try again later" });
  }
});


app.get("/profile", async (req, res) => {
  try {
    const token = req.headers["authorization"];
    console.log("token is:",token)
    if (!token) return res.status(401).json({ msg: "No token provided" });

    const decoded = jwt.verify(token, JWT_SECRET);

    const user = await Info.findById(decoded.id).select("-password");

    res.json(user);
  } catch (err) {
    return res.status(401).json({ msg: "Invalid or expired token" });
  }
});



app.get("/todos", async (req, res) => {
  try {
    const token = req.headers.authorization;
    if (!token) return res.status(401).json({ msg: "No token provided" });

    const decoded = jwt.verify(token, JWT_SECRET);
    const todos = await Todo.find({ userId: decoded.id }).sort({ createdAt: -1 });
    res.json(todos);
  } catch (err) {
    res.status(401).json({ msg: "Invalid or expired token" });
  }
});



app.post("/todos", async (req, res) => {
  try {
    const token = req.headers.authorization;
    if (!token) return res.status(401).json({ msg: "No token provided" });

    const decoded = jwt.verify(token, JWT_SECRET);
    const { todo } = req.body;
    if (!todo || todo.trim().length < 1)
      return res.status(400).json({ msg: "Todo cannot be empty" });

    const newTodo = new Todo({ userId: decoded.id, todo });
    await newTodo.save();

    res.json(newTodo);
  } catch (err) {
    res.status(500).json({ msg: "Server error" });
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

    res.json(updated);
  } catch (err) {
    res.status(500).json({ msg: "Server error" });
  }
});




app.delete("/todos/:id", async (req, res) => {
  try {
    const token = req.headers.authorization;
    if (!token) return res.status(401).json({ msg: "No token provided" });

    const decoded = jwt.verify(token, JWT_SECRET);

    await Todo.findOneAndDelete({ _id: req.params.id, userId: decoded.id });

    res.json({ msg: "Deleted successfully" });
  } catch (err) {
    res.status(500).json({ msg: "Server error" });
  }
});





app.listen(PORT, () => {
  console.log(`✅ Server running at http://localhost:${PORT}`);
});
