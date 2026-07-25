const jwt = require('jsonwebtoken');
const User = require('../models/User');

// Verify JWT and attach req.user
async function protect(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ message: 'Not signed in' });

    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'dev-secret');
    const user = await User.findById(decoded.id);
    if (!user || user.active === false) {
      return res.status(401).json({ message: 'Account not found or disabled' });
    }
    req.user = user;
    next();
  } catch (err) {
    res.status(401).json({ message: 'Session expired — sign in again' });
  }
}

// Restrict a route to specific roles, e.g. authorize('admin', 'manager')
function authorize(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ message: 'Your role cannot do this' });
    }
    next();
  };
}

module.exports = { protect, authorize };
