const path=require("path"),fs=require("fs"),express=require("express"),helmet=require("helmet"),cors=require("cors"),bcrypt=require("bcryptjs"),jwt=require("jsonwebtoken"),Database=require("better-sqlite3");
const app=express(),PORT=process.env.PORT||10000,USER=process.env.ADMIN_USERNAME||"hona_fatah",PASS=process.env.ADMIN_PASSWORD,SECRET=process.env.JWT_SECRET,DBPATH=process.env.DB_PATH||path.join(__dirname,"data","hona-fateh.sqlite");
if(!PASS||!SECRET){console.error("Set ADMIN_PASSWORD and JWT_SECRET");process.exit(1)}
fs.mkdirSync(path.dirname(DBPATH),{recursive:true});const db=new Database(DBPATH);db.pragma("journal_mode=WAL");
db.exec(`CREATE TABLE IF NOT EXISTS admins(username TEXT PRIMARY KEY,password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS content(id INTEGER PRIMARY KEY AUTOINCREMENT,type TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,image_url TEXT DEFAULT '',published INTEGER NOT NULL DEFAULT 1,created_at TEXT DEFAULT CURRENT_TIMESTAMP,updated_at TEXT DEFAULT CURRENT_TIMESTAMP);`);
if(!db.prepare("SELECT username FROM admins WHERE username=?").get(USER))db.prepare("INSERT INTO admins VALUES(?,?)").run(USER,bcrypt.hashSync(PASS,12));
app.use(helmet({contentSecurityPolicy:false}));app.use(cors());app.use(express.json({limit:"2mb"}));app.use(express.static(path.join(__dirname,"public")));
function auth(req,res,next){try{const t=(req.headers.authorization||"").replace(/^Bearer /,"");req.admin=jwt.verify(t,SECRET);next()}catch{res.status(401).json({error:"يلزم تسجيل دخول الإدارة."})}}
app.get("/api/health",(_,res)=>res.json({ok:true,app:"هنا فتح"}));
app.post("/api/admin/login",(req,res)=>{const a=db.prepare("SELECT * FROM admins WHERE username=?").get(String(req.body.username||""));if(!a||!bcrypt.compareSync(String(req.body.password||""),a.password_hash))return res.status(401).json({error:"اسم المستخدم أو كلمة المرور غير صحيحة."});res.json({token:jwt.sign({username:a.username},SECRET,{expiresIn:"8h"})})});
app.get("/api/content",(_,res)=>res.json(db.prepare("SELECT id,type,title,body,image_url,created_at FROM content WHERE published=1 ORDER BY created_at DESC").all()));
app.get("/api/admin/content",auth,(_,res)=>res.json(db.prepare("SELECT * FROM content ORDER BY created_at DESC").all()));
app.post("/api/admin/content",auth,(req,res)=>{const {type,title,body,image_url="",published=true}=req.body;if(!type||!title||!body)return res.status(400).json({error:"النوع والعنوان والمحتوى مطلوبة"});const r=db.prepare("INSERT INTO content(type,title,body,image_url,published) VALUES(?,?,?,?,?)").run(type,title,body,image_url,published?1:0);res.status(201).json({id:r.lastInsertRowid})});
app.delete("/api/admin/content/:id",auth,(req,res)=>{const r=db.prepare("DELETE FROM content WHERE id=?").run(Number(req.params.id));if(!r.changes)return res.status(404).json({error:"المحتوى غير موجود"});res.json({ok:true})});
app.get("*",(req,res,next)=>req.path.startsWith("/api/")?next():res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log("Hona Fatah listening on "+PORT));