const express = require('express')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')

const app = express()

app.use(express.json())

app.use((req, res, next) => {
    console.log("Middleware executed")
    next()
})

const authenticateToken = (req, res, next) => {

    const token = req.headers.authorization

    if (!token) {
        return res.status(401).json({
            success: false,
            error: "Token required"
        })
    }

    jwt.verify(token, "secretkey", (err, decoded) => {

        if (err) {
            return res.status(401).json({
                success: false,
                error: "Invalid token"
            })
        }

        req.user = decoded

        next()

    })

}

const notes = [{
    id: 1,
    text: "First Note",
    checkboxes: [{
        id: 1,
        task: "Clean House",
        status: "pending"
    }]
}]

const users = []

app.post('/user/register', (req, res) => {

    try {

        const { username, password } = req.body

        if (!username || !password) {
            return res.status(400).json({
                success: false,
                error: "username and password required"
            })
        }

        const existingUser = users.find(
            (user) => user.username === username
        )

        if (existingUser) {
            return res.status(400).json({
                success: false,
                error: "Username already exists"
            })
        }

        const hashedPassword = bcrypt.hashSync(password, 10)

        const newUser = {
            id: users.length + 1,
            username,
            password: hashedPassword
        }

        users.push(newUser)

        const token = jwt.sign(
            {
                id: newUser.id,
                username: newUser.username
            },
            "secretkey",
            {
                expiresIn: "1h"
            }
        )

        return res.status(200).json({
            success: true,
            data: newUser,
            token,
            message: "User registered successfully",
            error: null
        })

    } catch (error) {

        return res.status(500).json({
            success: false,
            error: error.message || "Internal Server Error"
        })

    }

})

app.post('/user/login', (req, res) => {

    try {

        const { username, password } = req.body

        if (!username || !password) {
            return res.status(400).json({
                success: false,
                error: "username and password required"
            })
        }

        const existingUser = users.find(
            (user) => user.username === username
        )

        if (!existingUser) {
            return res.status(404).json({
                success: false,
                error: "User not found"
            })
        }

        const isPasswordValid = bcrypt.compareSync(
            password,
            existingUser.password
        )

        if (!isPasswordValid) {
            return res.status(401).json({
                success: false,
                error: "Invalid password"
            })
        }

        const token = jwt.sign(
            {
                id: existingUser.id,
                username: existingUser.username
            },
            "secretkey",
            {
                expiresIn: "1h"
            }
        )

        return res.status(200).json({
            success: true,
            message: "Login successful",
            token,
            error: null
        })

    } catch (error) {

        return res.status(500).json({
            success: false,
            error: error.message || "Internal Server Error"
        })

    }

})

app.post('/notes', authenticateToken, (req, res) => {

    const { id, text, checkboxes } = req.body

    notes.push({
        id,
        text,
        checkboxes
    })

    return res.status(200).json({
        success: true,
        data: notes,
        error: null
    })

})

app.get('/notes', authenticateToken, (req, res) => {

    return res.status(200).json({
        success: true,
        message: "Authorized access",
        user: req.user,
        data: notes
    })

})

app.get('/notes/:id', authenticateToken, (req, res) => {

    const id = parseInt(req.params.id)

    const note = notes.find(
        (item) => item.id === id
    )

    if (!note) {
        return res.status(404).json({
            success: false,
            error: "Note not found"
        })
    }

    return res.status(200).json({
        success: true,
        data: note,
        error: null
    })

})

app.get('/note/query', authenticateToken, (req, res) => {

    const hastext = req.query.hastext === "true"

    console.log("Query parameter hastext:", hastext)

    const filtered = notes.filter(note => {

        if (hastext) {
            return note.text !== ""
        }

        return note.text === ""

    })

    return res.status(200).json({
        success: true,
        data: filtered,
        error: null
    })

})

app.listen(5000, () => {
    console.log("Server running on port 5000 : http://localhost:5000")
})