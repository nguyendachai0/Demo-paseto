import express from "express";
import { V4 } from "paseto";
import { generateKeyPairSync } from "crypto";

const app = express();
app.use(express.json());

const { publicKey, privateKey } = generateKeyPairSync("ed25519");

let keyPair;



// Fake user login route -> issues Paseto token
app.post("/login", async(req, res) => {
    const { username } = req.body;

    const token = await V4.sign(
        { sub: username, role: "user"}, //payload
        privateKey,
        { expiresIn: "1h" }
    );

    res.json({ token });
})

app.get("/profile", async (req, res) => {
    const authHeader = req.headers.authorization;
    if(!authHeader) return res.status(401).json({error: "No token"});

    const token = authHeader.replace("Bearer ", "");

    try {
        const payload = await V4.verify(token, publicKey);
        res.json({ message: "Access granted", payload});
    } catch (err) {
        res.status(401).json({error: "Invalid or expired token"});
    }
});

app.listen(3000, () => console.log("Paseto demo running on http://localhost:3000")
);
