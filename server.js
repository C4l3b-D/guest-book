
require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const nodemailer = require('nodemailer');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '10kb' }));
app.use(express.static('public'));

// --------------------------------------------------
// 1. ENVIRONMENT SETTINGS
// --------------------------------------------------

const SESSION_SECRET = process.env.SESSION_SECRET;

if (!process.env.MONGO_URI) {
    console.error('MONGO_URI is missing from .env');
    process.exit(1);
}

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
    console.error('SESSION_SECRET must contain at least 32 characters.');
    process.exit(1);
}

// --------------------------------------------------
// 2. CONNECT TO MONGODB
// --------------------------------------------------

mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log('MongoDB connected successfully!'))
    .catch(error => {
        console.error('MongoDB connection error:', error.message);
        process.exit(1);
    });

// --------------------------------------------------
// 3. ETHEREAL TEST EMAIL ACCOUNT
// --------------------------------------------------

// Ethereal is a test email service.
// It does not deliver emails to real inboxes.
// It provides a preview URL so you can read test emails.

let emailTransporter;

const emailTransporterReady = nodemailer.createTestAccount()
    .then(testAccount => {
        emailTransporter = nodemailer.createTransport({
            host: 'smtp.ethereal.email',
            port: 587,
            secure: false,
            auth: {
                user: testAccount.user,
                pass: testAccount.pass
            }
        });

        console.log('Ethereal test email account is ready.');
        return emailTransporter;
    })
    .catch(error => {
        console.error('Ethereal setup failed:', error.message);
        return null;
    });

// --------------------------------------------------
// 4. USER MODEL
// --------------------------------------------------

const userSchema = new mongoose.Schema({
    username: {
        type: String,
        required: true,
        unique: true,
        trim: true
    },

    email: {
        type: String,
        required: true,
        unique: true,
        trim: true,
        lowercase: true
    },

    password: {
        type: String,
        required: true
    },

    // Email verification
    emailVerified: {
        type: Boolean,
        default: false
    },

    verificationCodeHash: {
        type: String,
        default: null
    },

    verificationCodeExpires: {
        type: Date,
        default: null
    },

    // Password reset
    resetToken: {
        type: String,
        default: null
    },

    resetTokenExpires: {
        type: Date,
        default: null
    }
});

const User = mongoose.model('User', userSchema);

// --------------------------------------------------
// 5. GUESTBOOK ENTRY MODEL
// --------------------------------------------------

const guestbookEntrySchema = new mongoose.Schema({
    authorId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true
    },

    authorName: {
        type: String,
        required: true
    },

    message: {
        type: String,
        required: true,
        maxlength: 200
    }
}, {
    timestamps: true
});

const GuestbookEntry = mongoose.model(
    'GuestbookEntry',
    guestbookEntrySchema
);

// --------------------------------------------------
// 6. EMAIL HELPER
// --------------------------------------------------

async function sendEmail(to, subject, text) {
    const transporter = await emailTransporterReady;

    if (!transporter) {
        throw new Error('The email service is unavailable.');
    }

    const info = await transporter.sendMail({
        from: '"My Guestbook" <guestbook@example.com>',
        to,
        subject,
        text
    });

    const previewUrl = nodemailer.getTestMessageUrl(info);

    console.log('Ethereal email preview:', previewUrl);

    return previewUrl;
}

// --------------------------------------------------
// 7. VERIFICATION CODE HELPER
// --------------------------------------------------

async function sendVerificationCode(user) {
    // Generate a random six-digit code.
    const code = crypto.randomInt(100000, 1000000).toString();

    // Store only the hash of the code.
    user.verificationCodeHash = crypto
        .createHash('sha256')
        .update(code)
        .digest('hex');

    // Code expires after 15 minutes.
    user.verificationCodeExpires = new Date(
        Date.now() + 15 * 60 * 1000
    );

    await user.save();

    const previewUrl = await sendEmail(
        user.email,
        'Verify your My Guestbook email address',
        `Hello ${user.username},

Welcome to My Guestbook!

Your six-digit email verification code is:

${code}

Enter this code on the Guestbook website to verify your email address.

This code expires in 15 minutes.

If you did not create this account, you can ignore this email.`
    );

    return previewUrl;
}

// --------------------------------------------------
// 8. AUTHENTICATION TOKEN HELPERS
// --------------------------------------------------

function createToken(user) {
    const payload = {
        userId: user._id.toString(),
        username: user.username,
        expiresAt: Date.now() + (24 * 60 * 60 * 1000)
    };

    const encodedPayload = Buffer
        .from(JSON.stringify(payload))
        .toString('base64url');

    const signature = crypto
        .createHmac('sha256', SESSION_SECRET)
        .update(encodedPayload)
        .digest('base64url');

    return `${encodedPayload}.${signature}`;
}

function verifyToken(token) {
    if (typeof token !== 'string') return null;

    const parts = token.split('.');

    if (parts.length !== 2) return null;

    const [payload, signature] = parts;

    const expectedSignature = crypto
        .createHmac('sha256', SESSION_SECRET)
        .update(payload)
        .digest();

    let actualSignature;

    try {
        actualSignature = Buffer.from(signature, 'base64url');
    } catch {
        return null;
    }

    if (
        actualSignature.length !== expectedSignature.length ||
        !crypto.timingSafeEqual(actualSignature, expectedSignature)
    ) {
        return null;
    }

    try {
        const user = JSON.parse(
            Buffer.from(payload, 'base64url').toString()
        );

        if (user.expiresAt < Date.now()) return null;

        return user;
    } catch {
        return null;
    }
}

function authenticate(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({
            error: 'Please log in first.'
        });
    }

    const token = authHeader.split(' ')[1];
    const user = verifyToken(token);

    if (!user) {
        return res.status(401).json({
            error: 'Your session is invalid or expired. Please log in again.'
        });
    }

    req.user = user;
    next();
}

// --------------------------------------------------
// 9. REGISTER
// POST /api/register
// --------------------------------------------------

app.post('/api/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;

        if (
            typeof username !== 'string' ||
            typeof email !== 'string' ||
            typeof password !== 'string' ||
            !username.trim() ||
            !email.trim() ||
            !password
        ) {
            return res.status(400).json({
                error: 'Username, email and password are required.'
            });
        }

        const cleanUsername = username.trim();
        const cleanEmail = email.trim().toLowerCase();

        if (
            cleanUsername.length > 50 ||
            password.length < 8 ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)
        ) {
            return res.status(400).json({
                error: 'Enter a valid email, a username of 50 characters or fewer, and a password of at least 8 characters.'
            });
        }

        const existingUser = await User.findOne({
            $or: [
                { username: cleanUsername },
                { email: cleanEmail }
            ]
        });

        if (existingUser) {
            return res.status(409).json({
                error: 'That username or email address is already registered. If your account is unverified, use the resend verification option.'
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const newUser = new User({
            username: cleanUsername,
            email: cleanEmail,
            password: hashedPassword,
            emailVerified: false
        });

        await newUser.save();

        try {
            const previewUrl = await sendVerificationCode(newUser);

            return res.status(201).json({
                message: 'Your account has been created. Enter the six-digit verification code sent to your email.',
                email: newUser.email,
                previewUrl
            });

        } catch (emailError) {
            console.error('Verification email error:', emailError);

            return res.status(503).json({
                message: 'Your account was created, but the verification email could not be sent. Please try resending the code.',
                email: newUser.email
            });
        }

    } catch (error) {
        if (error.code === 11000) {
            return res.status(409).json({
                error: 'That username or email address is already registered.'
            });
        }

        console.error('Registration error:', error);

        return res.status(500).json({
            error: 'Registration failed. Please try again.'
        });
    }
});

// --------------------------------------------------
// 10. VERIFY EMAIL USING SIX-DIGIT CODE
// POST /api/verify-email
// --------------------------------------------------

app.post('/api/verify-email', async (req, res) => {
    try {
        const { email, code } = req.body;

        if (
            typeof email !== 'string' ||
            typeof code !== 'string' ||
            !email.trim() ||
            !/^\d{6}$/.test(code)
        ) {
            return res.status(400).json({
                error: 'Enter your email address and the six-digit verification code.'
            });
        }

        const user = await User.findOne({
            email: email.trim().toLowerCase()
        });

        if (!user) {
            return res.status(400).json({
                error: 'The email address or verification code is incorrect.'
            });
        }

        if (user.emailVerified) {
            return res.json({
                message: 'Your email address is already verified. You can log in.'
            });
        }

        const submittedHash = crypto
            .createHash('sha256')
            .update(code)
            .digest('hex');

        if (
            !user.verificationCodeHash ||
            !user.verificationCodeExpires ||
            user.verificationCodeExpires.getTime() < Date.now() ||
            submittedHash !== user.verificationCodeHash
        ) {
            return res.status(400).json({
                error: 'The verification code is incorrect or has expired. Please request a new code.'
            });
        }

        user.emailVerified = true;
        user.verificationCodeHash = null;
        user.verificationCodeExpires = null;

        await user.save();

        return res.json({
            message: 'Your email has been verified successfully! You can now log in.'
        });

    } catch (error) {
        console.error('Email verification error:', error);

        return res.status(500).json({
            error: 'Could not verify your email. Please try again.'
        });
    }
});

// --------------------------------------------------
// 11. RESEND VERIFICATION CODE
// POST /api/resend-verification
// --------------------------------------------------

app.post('/api/resend-verification', async (req, res) => {
    try {
        const { email } = req.body;

        if (typeof email !== 'string' || !email.trim()) {
            return res.status(400).json({
                error: 'Please enter your email address.'
            });
        }

        const user = await User.findOne({
            email: email.trim().toLowerCase()
        });

        if (!user || user.emailVerified) {
            return res.json({
                message: 'If an unverified account exists for that email, a new verification code has been sent.'
            });
        }

        const previewUrl = await sendVerificationCode(user);

        return res.json({
            message: 'A new verification code has been sent.',
            email: user.email,
            previewUrl
        });

    } catch (error) {
        console.error('Resend verification error:', error);

        return res.status(500).json({
            error: 'Could not send a new verification code. Please try again.'
        });
    }
});

// --------------------------------------------------
// 12. LOGIN
// POST /api/login
// --------------------------------------------------

app.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        if (
            typeof username !== 'string' ||
            typeof password !== 'string' ||
            !username.trim() ||
            !password
        ) {
            return res.status(400).json({
                error: 'Username and password are required.'
            });
        }

        const user = await User.findOne({
            username: username.trim()
        });

        if (!user) {
            return res.status(401).json({
                error: 'Invalid username or password.'
            });
        }

        const passwordMatches = await bcrypt.compare(
            password,
            user.password
        );

        if (!passwordMatches) {
            return res.status(401).json({
                error: 'Invalid username or password.'
            });
        }

        // Do not allow login before email verification.
        if (!user.emailVerified) {
            return res.status(403).json({
                error: 'Please verify your email address before logging in.',
                code: 'EMAIL_NOT_VERIFIED',
                email: user.email
            });
        }

        const token = createToken(user);

        return res.json({
            userId: user._id,
            username: user.username,
            token
        });

    } catch (error) {
        console.error('Login error:', error);

        return res.status(500).json({
            error: 'Login failed. Please try again.'
        });
    }
});

// --------------------------------------------------
// 13. FORGOT PASSWORD
// POST /api/forgot-password
// --------------------------------------------------

app.post('/api/forgot-password', async (req, res) => {
    try {
        const { email } = req.body;

        if (typeof email !== 'string' || !email.trim()) {
            return res.status(400).json({
                error: 'Please enter your email address.'
            });
        }

        const user = await User.findOne({
            email: email.trim().toLowerCase()
        });

        if (!user) {
            return res.status(404).json({
                error: 'No account was found with that email address.'
            });
        }

        const resetCode = crypto.randomInt(100000, 1000000).toString();

        user.resetToken = resetCode;
        user.resetTokenExpires = new Date(
            Date.now() + 15 * 60 * 1000
        );

        await user.save();

        const previewUrl = await sendEmail(
            user.email,
            'Your Guestbook Password Reset Code',
            `Hello ${user.username},

Your password reset code is:

${resetCode}

This code expires in 15 minutes.

If you did not request this, you can ignore this email.`
        );

        return res.json({
            message: 'Your password reset code has been sent.',
            previewUrl
        });

    } catch (error) {
        console.error('Forgot password error:', error);

        return res.status(500).json({
            error: 'Could not send the password reset email. Please try again.'
        });
    }
});

// --------------------------------------------------
// 14. RESET PASSWORD
// POST /api/reset-password
// --------------------------------------------------

app.post('/api/reset-password', async (req, res) => {
    try {
        const { email, resetToken, newPassword } = req.body;

        if (
            typeof email !== 'string' ||
            typeof resetToken !== 'string' ||
            typeof newPassword !== 'string' ||
            !email.trim() ||
            !/^\d{6}$/.test(resetToken) ||
            !newPassword
        ) {
            return res.status(400).json({
                error: 'Email, six-digit reset code and new password are required.'
            });
        }

        if (newPassword.length < 8) {
            return res.status(400).json({
                error: 'Your new password must be at least 8 characters.'
            });
        }

        const user = await User.findOne({
            email: email.trim().toLowerCase()
        });

        if (
            !user ||
            user.resetToken !== resetToken ||
            !user.resetTokenExpires ||
            user.resetTokenExpires.getTime() < Date.now()
        ) {
            return res.status(400).json({
                error: 'The email or reset code is incorrect or the code has expired.'
            });
        }

        user.password = await bcrypt.hash(newPassword, 10);
        user.resetToken = null;
        user.resetTokenExpires = null;

        await user.save();

        return res.json({
            message: 'Your password has been reset successfully. You can now log in.'
        });

    } catch (error) {
        console.error('Reset password error:', error);

        return res.status(500).json({
            error: 'Could not reset your password. Please try again.'
        });
    }
});

// --------------------------------------------------
// 15. GET GUESTBOOK ENTRIES
// GET /api/entries
// --------------------------------------------------

app.get('/api/entries', async (req, res) => {
    try {
        const entries = await GuestbookEntry.find()
            .sort({ createdAt: -1 });

        return res.json(entries);

    } catch (error) {
        console.error('Fetch entries error:', error);

        return res.status(500).json({
            error: 'Could not load guestbook entries.'
        });
    }
});

// --------------------------------------------------
// 16. POST A GUESTBOOK ENTRY
// POST /api/entries
// --------------------------------------------------

app.post('/api/entries', authenticate, async (req, res) => {
    try {
        const { message } = req.body;

        if (
            typeof message !== 'string' ||
            !message.trim()
        ) {
            return res.status(400).json({
                error: 'Please enter a message.'
            });
        }

        if (message.trim().length > 200) {
            return res.status(400).json({
                error: 'Your message cannot exceed 200 characters.'
            });
        }

        const user = await User.findById(req.user.userId);

        if (!user || !user.emailVerified) {
            return res.status(401).json({
                error: 'Your account is not available for signing the guestbook.'
            });
        }

        const newEntry = new GuestbookEntry({
            authorId: user._id,
            authorName: user.username,
            message: message.trim()
        });

        await newEntry.save();

        return res.status(201).json({
            message: 'Your guestbook entry was saved!',
            entry: newEntry
        });

    } catch (error) {
        console.error('Save entry error:', error);

        return res.status(500).json({
            error: 'Could not save your guestbook entry.'
        });
    }
});

// --------------------------------------------------
// 17. START SERVER
// --------------------------------------------------

app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});
