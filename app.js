const path = require("node:path");

const pool = require("./db/pool");

const express = require("express");
const flash = require("connect-flash");




const session = require("express-session");
const passport = require("passport");
const LocalStrategy = require("passport-local").Strategy;
const app = express();
const bcrypt = require("bcryptjs");
require("dotenv").config();
app.use(express.static(path.join(__dirname, "public")));




app.set("views", path.join(__dirname, "views"));
app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: false }));

app.use(session({
    secret: "cats",
    resave: false,
    saveUninitialized: false
}));


app.use(passport.initialize());
app.use(passport.session());
app.use(flash());
app.use((req, res, next) => {
    res.locals.error = req.flash("error");       // passport error messages
    res.locals.success = req.flash("success");   // custom messages
    next();
});



app.get("/sign-up", (req, res) => {
    res.render("signup", { error: null })
})
app.post("/sign-up", async (req, res, next) => {
    try {
        const { firstName, lastName, email, password, confirmPassword } = req.body;
        if (!firstName || !lastName || !email || !password || !confirmPassword) {
            return res.render("signup", { error: "All fields are required." });
        }
        if (password !== confirmPassword) {
            return res.render("signup", { error: "Passwords do not match." });
        }


        const hashedPassword = await bcrypt.hash(req.body.password, 10);

        await pool.query("INSERT INTO users (first_name,last_name,email,password_hash) VALUES ($1,$2,$3,$4) ", [firstName, lastName, email, hashedPassword]);


        res.redirect("/index");
    } catch (error) {
        console.error(error);
        next(error);
    }
});
passport.use(
    new LocalStrategy({ usernameField: "email" }, async (email, password, done) => {
        try {
            const { rows } = await pool.query(
                "SELECT * FROM users WHERE email = $1",
                [email]
            );

            const user = rows[0];
            if (!user) {
                return done(null, false, { message: "Incorrect email" });
            }

            const isMatch = await bcrypt.compare(password, user.password_hash);
            if (!isMatch) {
                return done(null, false, { message: "Incorrect password" });
            }

            return done(null, user);
        } catch (err) {
            done(err);
        }
    })
);
passport.serializeUser((user, done) => {

    done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
    try {
        const { rows } = await pool.query("SELECT * FROM users WHERE id = $1", [id]);

        if (rows.length > 0) {
            done(null, rows[0]);
        } else {
            done(null, false);
        }
    } catch (err) {
        done(err, null);
    }
});

app.get("/logout", (req, res, next) => {
    req.logout(err => {
        if (err) return next(err);
        res.redirect("/index");
    });
});


app.get("/login", (req, res) => {
    res.render("login", { user: null });
})
app.get("/message", checkAuthenticated, (req, res) => {
    res.render("message", { user: null })
})

app.post("/message", checkAuthenticated, async (req, res) => {
    try {
        const { title, message } = req.body;

        await pool.query(
            "INSERT INTO messages (title, text, user_id) VALUES ($1, $2, $3)",
            [title, message, req.user.id]
        );


        const { rows: messages } = await pool.query(
            "SELECT * FROM messages ORDER BY id DESC"
        );
        res.render("index", { messages, user: req.user });
    } catch (err) {
        console.error(err);
        res.status(500).send("Error inserting message");
    }
});

app.get("/index", async (req, res) => {
    try {
        const { rows: messages } = await pool.query(
            "SELECT * FROM messages ORDER BY id DESC"
        );

        res.render("index", {
            messages,
            user: req.user || null
        });
    } catch (err) {
        console.error(err);
        res.status(500).send("Error loading messages");
    }
});

app.post("/login", checkNotAuthenticated,
    passport.authenticate("local", {
        successRedirect: "/index",
        failureRedirect: "/login",
        failureFlash: true
    })
);
app.get("/membership", checkAuthenticated, (req, res) => {
    res.render("membership", { message: null })
})
app.post("/membership", checkAuthenticated, async (req, res) => {
    const code = req.body.code;
    if (code !== "2004") { res.render("membership", { error: "Wrong Code" }); }
    await pool.query("UPDATE users SET is_member = true WHERE id = $1", [req.user.id]);
    req.user.is_member = true;


    res.redirect("/index");
});
app.post("/admin", checkAuthenticated, async (req, res) => {

    const code = req.body.code;
    if (code !== "2025") { res.render("admin", { error: "Wrong Code" }); }
    await pool.query("UPDATE users SET is_admin = true WHERE id = $1", [req.user.id]);
    req.user.is_admin = true;


    res.redirect("/index");
});
app.get("/admin", checkAuthenticated, (req, res) => {
    res.render("admin", { message: null })
})

app.post("/delete", checkAuthenticated, async (req, res) => {
    const { messageId } = req.body;
    await pool.query("DELETE FROM messages WHERE id = $1", [messageId]);
    res.redirect("/index")

})




function checkAuthenticated(req, res, next) {
    if (req.isAuthenticated()) {
        return next()
    }

    res.redirect('/index')
}

function checkNotAuthenticated(req, res, next) {
    if (req.isAuthenticated()) {
        return res.redirect('/login')
    }
    next()
}


app.listen(3000, (error) => {
    if (error) {
        throw error;
    }
    console.log("app listening on port 3000!");
});
