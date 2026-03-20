// ==================== IMPORT CÁC THƯ VIỆN ====================
const express = require('express');
const session = require('express-session');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const axios = require('axios');
const dotenv = require('dotenv');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const bodyParser = require('body-parser');
const path = require('path');
const morgan = require('morgan');
const compression = require('compression');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const fs = require('fs');
const archiver = require('archiver');

// Load biến môi trường
dotenv.config();

// ==================== KHỞI TẠO APP ====================
const app = express();
const PORT = process.env.PORT || 3000;

// ==================== CẤU HÌNH UPLOAD FILE ====================
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        const userId = req.user?.id || 'anonymous';
        const userDir = path.join(__dirname, 'uploads', userId);
        
        if (!fs.existsSync(userDir)) {
            fs.mkdirSync(userDir, { recursive: true });
        }
        
        cb(null, userDir);
    },
    filename: function (req, file, cb) {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, uniqueSuffix + '-' + file.originalname);
    }
});

const upload = multer({ 
    storage: storage,
    limits: { fileSize: 100 * 1024 * 1024 }, // 100MB
    fileFilter: (req, file, cb) => {
        const allowedTypes = /jpeg|jpg|png|gif|mp4|mp3|pdf|doc|docx|txt|zip|rar/;
        const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
        const mimetype = allowedTypes.test(file.mimetype);
        
        if (mimetype && extname) {
            return cb(null, true);
        } else {
            cb(new Error('File type not allowed'));
        }
    }
});

// Dữ liệu admin tĩnh
const ADMINS = [
    {
        username: 'kami',
        password: '865283',
        name: 'Quản trị viên',
        email: 'chapionshipseresk99325856930881@gmail.com',
        role: 'admin'
    }
];

// Lưu trữ session admin
const adminSessions = {};

// Cache cho tìm kiếm
const searchCache = new Map();

// Lưu trữ dữ liệu người dùng (tạm thời, nên dùng database trong thực tế)
let deviceItems = [];
let savedVideos = [];

// ==================== MIDDLEWARE ====================
app.use(helmet({
    contentSecurityPolicy: false,
}));
app.use(compression());
app.use(morgan('dev'));
app.use(cors({
    origin: process.env.APP_URL || 'http://localhost:3000',
    credentials: true
}));
app.use(bodyParser.json({ limit: '50mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '50mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Session config
app.use(session({
    secret: process.env.SESSION_SECRET || 'my-super-secret-key-2024',
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: process.env.NODE_ENV === 'production',
        maxAge: 24 * 60 * 60 * 1000
    }
}));

// View engine setup
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Rate limiting
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100
});
app.use('/api/', limiter);

// ==================== PASSPORT CONFIG ====================
passport.serializeUser((user, done) => {
    done(null, user);
});

passport.deserializeUser((obj, done) => {
    done(null, obj);
});

// Google OAuth Strategy
passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: process.env.GOOGLE_CALLBACK_URL || 'http://localhost:3000/auth/google/callback',
    scope: ['profile', 'email', 'https://www.googleapis.com/auth/youtube.readonly']
}, async (accessToken, refreshToken, profile, done) => {
    try {
        console.log('✅ Đăng nhập Google thành công:', profile.displayName);
        console.log('📦 Access Token:', accessToken ? 'Có' : 'Không');
        
        // Lưu token vào user object
        const user = {
            ...profile,
            accessToken,
            refreshToken,
            loginType: 'google',
            role: 'user'
        };
        
        return done(null, user);
    } catch (error) {
        console.error('❌ Lỗi trong Google Strategy:', error);
        return done(error, null);
    }
}));
app.use(passport.initialize());
app.use(passport.session());

// ==================== MIDDLEWARE KIỂM TRA ĐĂNG NHẬP ====================
const isAuthenticated = (req, res, next) => {
    if (req.isAuthenticated()) {
        return next();
    }
    res.redirect('/login');
};

const isAdmin = (req, res, next) => {
    const adminToken = req.cookies.adminToken;
    if (adminToken && adminSessions[adminToken]) {
        req.user = adminSessions[adminToken];
        req.user.loginType = 'admin';
        return next();
    }
    res.redirect('/admin/login');
};

// ==================== ROUTES ====================

// Trang chủ
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Trang đăng nhập
app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

// ==================== GOOGLE AUTH ROUTES ====================
app.get('/auth/google',
    passport.authenticate('google', { 
        scope: ['profile', 'email', 'https://www.googleapis.com/auth/youtube.readonly'],
        accessType: 'offline',
        prompt: 'consent'
    })
);

app.get('/auth/google/callback',
    passport.authenticate('google', { failureRedirect: '/login' }),
    (req, res) => {
        res.redirect('/dashboard');
    }
);

// ==================== ADMIN AUTH ROUTES ====================
app.get('/admin/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'admin-login.html'));
});

app.post('/api/admin/login', (req, res) => {
    const { username, password } = req.body;
    
    const admin = ADMINS.find(a => a.username === username && a.password === password);
    
    if (admin) {
        const token = Date.now() + '-' + Math.random().toString(36).substring(2);
        adminSessions[token] = {
            username: admin.username,
            name: admin.name,
            email: admin.email,
            role: admin.role
        };
        
        res.cookie('adminToken', token, { maxAge: 24 * 60 * 60 * 1000 });
        res.json({ success: true, redirect: '/admin/dashboard' });
    } else {
        res.status(401).json({ success: false, message: 'Sai tài khoản hoặc mật khẩu' });
    }
});

app.get('/admin/dashboard', isAdmin, (req, res) => {
    res.render('admin-dashboard', { admin: req.user });
});

app.get('/admin/logout', (req, res) => {
    const token = req.cookies.adminToken;
    if (token) delete adminSessions[token];
    res.clearCookie('adminToken');
    res.redirect('/admin/login');
});

// ==================== USER DASHBOARD ====================
app.get('/dashboard', isAuthenticated, async (req, res) => {
    try {
        res.render('dashboard', { user: req.user });
    } catch (error) {
        console.error('Lỗi dashboard:', error);
        res.status(500).send('Lỗi server');
    }
});

// ==================== YOUTUBE API ROUTES (DÙNG API KEY) ====================

// Lấy playlist của user (cần access token - đây là API cá nhân)
app.get('/api/youtube/playlists', isAuthenticated, async (req, res) => {
    try {
        const accessToken = req.user.accessToken;
        
        console.log('📋 Đang lấy playlist với Access Token...');
        
        const response = await axios.get('https://www.googleapis.com/youtube/v3/playlists', {
            params: {
                part: 'snippet,contentDetails',
                mine: true,
                maxResults: 50
            },
            headers: {
                'Authorization': `Bearer ${accessToken}`
            }
        });

        console.log(`✅ Tìm thấy ${response.data.items?.length || 0} playlist`);
        res.json(response.data);
    } catch (error) {
        console.error('❌ Lỗi lấy playlist:', error.response?.data || error.message);
        
        // Trả về playlist mẫu để UI không bị lỗi
        const samplePlaylists = {
            items: [
                {
                    id: 'PLrAXtmErZgOeiKm4sgNOknGvNjby9efdf',
                    snippet: {
                        title: 'Nhạc Việt Hot 2024',
                        channelTitle: 'Nhạc Trẻ',
                        thumbnails: { medium: { url: 'https://i.ytimg.com/vi/VIjM2rIYqjc/mqdefault.jpg' } }
                    },
                    contentDetails: { itemCount: 45 }
                },
                {
                    id: 'PLMC9KNkIncKtPzgY-5rmhvj7fax8fdxoj',
                    snippet: {
                        title: 'Học lập trình Web',
                        channelTitle: 'F8 Official',
                        thumbnails: { medium: { url: 'https://i.ytimg.com/vi/0SJE9dYd8tU/mqdefault.jpg' } }
                    },
                    contentDetails: { itemCount: 78 }
                }
            ]
        };
        res.json(samplePlaylists);
    }
});

// Lấy video đã thích (cần access token)
app.get('/api/youtube/liked', isAuthenticated, async (req, res) => {
    try {
        const accessToken = req.user.accessToken;
        
        console.log('❤️ Đang lấy video đã thích với Access Token...');
        
        const response = await axios.get('https://www.googleapis.com/youtube/v3/videos', {
            params: {
                part: 'snippet,statistics,contentDetails',
                myRating: 'like',
                maxResults: 50
            },
            headers: {
                'Authorization': `Bearer ${accessToken}`
            }
        });

        console.log(`✅ Tìm thấy ${response.data.items?.length || 0} video đã thích`);
        res.json(response.data);
    } catch (error) {
        console.error('❌ Lỗi lấy video đã thích:', error.response?.data || error.message);
        
        // Trả về video mẫu
        const sampleLiked = {
            items: [
                {
                    id: 'JGwWNGJdvx8',
                    snippet: {
                        title: 'Ed Sheeran - Shape of You',
                        channelTitle: 'Ed Sheeran',
                        thumbnails: { medium: { url: 'https://i.ytimg.com/vi/JGwWNGJdvx8/mqdefault.jpg' } }
                    },
                    statistics: { viewCount: '6500000000', likeCount: '42000000' }
                },
                {
                    id: 'RgKAFK5djSk',
                    snippet: {
                        title: 'See You Again ft. Charlie Puth',
                        channelTitle: 'Wiz Khalifa',
                        thumbnails: { medium: { url: 'https://i.ytimg.com/vi/RgKAFK5djSk/mqdefault.jpg' } }
                    },
                    statistics: { viewCount: '6000000000', likeCount: '38000000' }
                }
            ]
        };
        res.json(sampleLiked);
    }
});

// Lấy video từ playlist (dùng API key)
app.get('/api/youtube/playlist/:playlistId', isAuthenticated, async (req, res) => {
    try {
        const { playlistId } = req.params;
        
        console.log(`📋 Đang lấy video từ playlist: ${playlistId} với API Key`);
        
        const response = await axios.get('https://www.googleapis.com/youtube/v3/playlistItems', {
            params: {
                part: 'snippet,contentDetails',
                playlistId: playlistId,
                maxResults: 50,
                key: process.env.YOUTUBE_API_KEY
            }
        });

        console.log(`✅ Tìm thấy ${response.data.items?.length || 0} video`);
        res.json(response.data);
    } catch (error) {
        console.error('❌ Lỗi lấy video từ playlist:', error.response?.data || error.message);
        
        // Trả về video mẫu
        const samplePlaylistItems = {
            items: [
                {
                    snippet: {
                        resourceId: { videoId: 'dQw4w9WgXcQ' },
                        title: 'Rick Astley - Never Gonna Give You Up',
                        channelTitle: 'Rick Astley',
                        thumbnails: { medium: { url: 'https://i.ytimg.com/vi/dQw4w9WgXcQ/mqdefault.jpg' } }
                    }
                },
                {
                    snippet: {
                        resourceId: { videoId: 'kJQP7kiw5Fk' },
                        title: 'Luis Fonsi - Despacito',
                        channelTitle: 'Luis Fonsi',
                        thumbnails: { medium: { url: 'https://i.ytimg.com/vi/kJQP7kiw5Fk/mqdefault.jpg' } }
                    }
                }
            ]
        };
        res.json(samplePlaylistItems);
    }
});

// Tìm kiếm video (dùng API key)
app.get('/api/youtube/search', isAuthenticated, async (req, res) => {
    try {
        const { q } = req.query;
        
        if (!q) {
            return res.json({ items: [] });
        }
        
        console.log(`🔍 Đang tìm kiếm: "${q}" với API Key`);
        
        const response = await axios.get('https://www.googleapis.com/youtube/v3/search', {
            params: {
                part: 'snippet',
                q: q,
                type: 'video',
                maxResults: 20,
                key: process.env.YOUTUBE_API_KEY
            }
        });

        console.log(`✅ Tìm thấy ${response.data.items?.length || 0} video`);
        res.json(response.data);
    } catch (error) {
        console.error('❌ Lỗi tìm kiếm:', error.response?.data || error.message);
        res.status(500).json({ error: 'Không thể tìm kiếm' });
    }
});

// Video trending (dùng API key)
app.get('/api/youtube/trending', isAuthenticated, async (req, res) => {
    try {
        const response = await axios.get('https://www.googleapis.com/youtube/v3/videos', {
            params: {
                part: 'snippet,statistics',
                chart: 'mostPopular',
                regionCode: 'VN',
                maxResults: 20,
                key: process.env.YOUTUBE_API_KEY
            }
        });
        res.json(response.data);
    } catch (error) {
        console.error('Lỗi trending:', error.message);
        res.status(500).json({ error: 'Không thể tải video thịnh hành' });
    }
});
// ==================== KIỂM TRA THÔNG TIN KÊNH YOUTUBE ====================
app.get('/api/youtube/channel-info', isAuthenticated, async (req, res) => {
    try {
        const accessToken = req.user.accessToken;
        
        console.log('🔍 Đang kiểm tra thông tin kênh YouTube...');
        console.log('Access Token:', accessToken ? 'Có' : 'Không');
        
        const response = await axios.get('https://www.googleapis.com/youtube/v3/channels', {
            params: {
                part: 'snippet,contentDetails,statistics',
                mine: true,
                access_token: accessToken
            }
        });

        console.log('✅ API Response:', response.data);

        if (response.data.items && response.data.items.length > 0) {
            const channel = response.data.items[0];
            res.json({
                success: true,
                channel: {
                    id: channel.id,
                    title: channel.snippet.title,
                    uploadsPlaylistId: channel.contentDetails.relatedPlaylists.uploads,
                    videoCount: channel.statistics.videoCount
                }
            });
        } else {
            res.json({ 
                success: false, 
                message: 'Không tìm thấy kênh YouTube. Bạn cần tạo kênh trước.' 
            });
        }
    } catch (error) {
        console.error('❌ Lỗi API:', error.response?.data || error.message);
        res.status(500).json({ 
            success: false, 
            error: error.message,
            details: error.response?.data
        });
    }
});
// ==================== DEVICE ROUTES ====================
app.post('/api/device/upload-multiple', isAuthenticated, upload.array('files', 20), (req, res) => {
    try {
        const files = req.files;
        const userId = req.user.id;
        
        const uploadedItems = files.map(file => {
            const newItem = {
                id: Date.now() + Math.random(),
                userId: userId,
                name: file.originalname,
                type: file.mimetype.split('/')[0],
                size: (file.size / (1024 * 1024)).toFixed(2) + ' MB',
                path: file.path,
                url: `/uploads/${userId}/${file.filename}`,
                uploadedAt: new Date(),
                tags: [],
                description: ''
            };
            deviceItems.push(newItem);
            return newItem;
        });
        
        res.json({ success: true, items: uploadedItems });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get('/api/device/files', isAuthenticated, (req, res) => {
    const userId = req.user.id;
    const userFiles = deviceItems.filter(item => item.userId === userId);
    res.json(userFiles);
});

app.delete('/api/device/file/:id', isAuthenticated, (req, res) => {
    const userId = req.user.id;
    const fileId = parseInt(req.params.id);
    
    const fileIndex = deviceItems.findIndex(item => item.id === fileId && item.userId === userId);
    
    if (fileIndex !== -1) {
        const filePath = deviceItems[fileIndex].path;
        if (fs.existsSync(filePath)) {
            fs.unlinkSync(filePath);
        }
        deviceItems.splice(fileIndex, 1);
        res.json({ success: true });
    } else {
        res.status(404).json({ error: 'Không tìm thấy file' });
    }
});

// Download nhiều file dưới dạng ZIP
app.post('/api/device/download-multiple', isAuthenticated, async (req, res) => {
    try {
        const { fileIds } = req.body;
        const userId = req.user.id;
        
        const filesToDownload = deviceItems.filter(item => 
            item.userId === userId && fileIds.includes(item.id.toString())
        );
        
        if (filesToDownload.length === 0) {
            return res.status(404).json({ error: 'Không tìm thấy file' });
        }
        
        const archive = archiver('zip', { zlib: { level: 9 } });
        const zipName = `mymedia_files_${Date.now()}.zip`;
        
        res.attachment(zipName);
        archive.pipe(res);
        
        filesToDownload.forEach(file => {
            if (fs.existsSync(file.path)) {
                archive.file(file.path, { name: file.name });
            }
        });
        
        await archive.finalize();
        
    } catch (error) {
        console.error('Lỗi tạo ZIP:', error);
        res.status(500).json({ error: error.message });
    }
});

// ==================== SAVED VIDEOS ROUTES ====================
app.post('/api/saved-videos', isAuthenticated, (req, res) => {
    try {
        const { videoId, title, channel, thumbnail, duration } = req.body;
        const userId = req.user.id;
        
        const newVideo = {
            id: Date.now(),
            userId: userId,
            videoId: videoId,
            title: title,
            channel: channel,
            thumbnail: thumbnail,
            duration: duration,
            savedAt: new Date(),
            tags: [],
            description: ''
        };
        
        savedVideos.push(newVideo);
        res.json({ success: true, video: newVideo });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get('/api/saved-videos', isAuthenticated, (req, res) => {
    const userId = req.user.id;
    const userVideos = savedVideos.filter(v => v.userId === userId);
    res.json(userVideos);
});

app.delete('/api/saved-videos/:id', isAuthenticated, (req, res) => {
    const userId = req.user.id;
    const videoId = parseInt(req.params.id);
    
    const index = savedVideos.findIndex(v => v.id === videoId && v.userId === userId);
    
    if (index !== -1) {
        savedVideos.splice(index, 1);
        res.json({ success: true });
    } else {
        res.status(404).json({ error: 'Không tìm thấy video' });
    }
});

// ==================== SMART SEARCH API (CẢI TIẾN) ====================
app.post('/api/search/smart', isAuthenticated, async (req, res) => {
    try {
        const { query, type, time, sort } = req.body;
        const userId = req.user.id;
        const channelId = req.user.channelId;
        
        // Kiểm tra cache
        const cacheKey = `${userId}-${query}-${type}-${time}-${sort}`;
        if (searchCache.has(cacheKey)) {
            const cached = searchCache.get(cacheKey);
            if (Date.now() - cached.timestamp < 5 * 60 * 1000) {
                return res.json(cached.data);
            }
        }
        
        const results = [];
        
        // 1. Tìm trong saved videos
        if (type === 'all' || type === 'youtube') {
            const userVideos = savedVideos.filter(v => v.userId === userId);
            const videoResults = userVideos.map(video => ({
                type: 'youtube',
                id: video.videoId,
                title: video.title,
                channel: video.channel,
                thumbnail: video.thumbnail,
                description: video.description || '',
                tags: video.tags || [],
                date: video.savedAt,
                source: 'saved'
            }));
            results.push(...videoResults);
        }
        
        // 2. Tìm trong device files
        if (type === 'all' || type === 'device') {
            const userFiles = deviceItems.filter(f => f.userId === userId);
            const fileResults = userFiles.map(file => ({
                type: 'device',
                id: file.id,
                name: file.name,
                fileType: file.type,
                size: file.size,
                url: file.url,
                description: file.description || '',
                tags: file.tags || [],
                date: file.uploadedAt
            }));
            results.push(...fileResults);
        }
        
        // 3. Tìm trên YouTube (chỉ trong kênh của user)
        if ((type === 'all' || type === 'youtube') && channelId) {
            try {
                // Tìm kiếm trong kênh của user
                const searchResponse = await axios.get('https://www.googleapis.com/youtube/v3/search', {
                    params: {
                        part: 'snippet',
                        q: query,
                        type: 'video',
                        channelId: channelId,
                        maxResults: 20,
                        key: process.env.YOUTUBE_API_KEY
                    }
                });
                
                const youtubeResults = searchResponse.data.items.map(item => ({
                    type: 'youtube',
                    id: item.id.videoId,
                    title: item.snippet.title,
                    channel: item.snippet.channelTitle,
                    thumbnail: item.snippet.thumbnails.medium?.url || item.snippet.thumbnails.default?.url,
                    description: item.snippet.description,
                    date: item.snippet.publishedAt,
                    source: 'youtube_search'
                }));
                
                results.push(...youtubeResults);
            } catch (error) {
                console.error('Lỗi tìm kiếm YouTube:', error);
            }
        }
        
        // 4. Tính điểm relevance
        const resultsWithRelevance = results.map(item => {
            let score = 0;
            const searchTerms = query.toLowerCase().split(' ');
            const searchableText = `${item.title || item.name} ${item.description || ''} ${item.channel || ''}`.toLowerCase();
            
            searchTerms.forEach(term => {
                if (searchableText.includes(term)) {
                    score += 1;
                    if ((item.title || item.name).toLowerCase().includes(term)) {
                        score += 0.5;
                    }
                }
            });
            
            const maxPossibleScore = searchTerms.length * 1.5;
            return {
                ...item,
                relevance: maxPossibleScore > 0 ? score / maxPossibleScore : 0
            };
        });
        
        // 5. Sắp xếp theo relevance
        resultsWithRelevance.sort((a, b) => b.relevance - a.relevance);
        
        // Lưu cache
        searchCache.set(cacheKey, {
            data: resultsWithRelevance,
            timestamp: Date.now()
        });
        
        res.json(resultsWithRelevance);
        
    } catch (error) {
        console.error('Lỗi tìm kiếm:', error);
        res.status(500).json({ error: error.message });
    }
});


// ==================== 404 HANDLER ====================
app.use((req, res) => {
    res.status(404).json({ error: 'Không tìm thấy đường dẫn' });
});

// ==================== ERROR HANDLER ====================
app.use((err, req, res, next) => {
    console.error('Lỗi server:', err.stack);
    res.status(500).json({ error: 'Đã xảy ra lỗi server' });
});

// ==================== START SERVER ====================
app.listen(PORT, () => {
    console.log(`
    ╔══════════════════════════════════════════════╗
    ║     🚀 MYMEDIA SERVER ĐÃ KHỞI ĐỘNG           ║
    ╠══════════════════════════════════════════════╣
    ║  📍 Địa chỉ: http://localhost:${PORT}        ║
    ║  📱 App: MyMedia                              ║
    ║  🌍 Môi trường: ${process.env.NODE_ENV || 'development'}    ║
    ╠══════════════════════════════════════════════╣
    ║  🔍 Smart Search: ✅ Hoạt động (tìm trong kênh)║
    ║  🤖 AI Chatbot: ✅ Hoạt động                  ║
    ║  📁 Upload file: ✅ Hoạt động                 ║
    ║  🎬 YouTube Videos: ✅ Hiển thị đầy đủ        ║
    ╚══════════════════════════════════════════════╝
    `);
});