const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const supabase = require('./supabaseClient');

const JWT_SECRET = process.env.JWT_SECRET;

// Generate JWT token
function generateToken(userId, email, passwordChangedAt) {
  return jwt.sign(
    { 
      userId, 
      email,
      passwordChangedAt: passwordChangedAt || Date.now()
    },
    JWT_SECRET,
    { expiresIn: '1h' }
  );
}

// Verify JWT token and check if password was changed after token was issued
async function verifyToken(token) {
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    
    // Fetch user with role information
    const { data: user, error } = await supabase
      .from('users')
      .select(`
        id, 
        name, 
        email, 
        password_changed_at,
        role_id,
        roles (
          id,
          name,
          can_post_login,
          can_get_my_user,
          can_get_users,
          can_post_products,
          can_post_products_with_image,
          can_get_bestsellers
        )
      `)
      .eq('id', decoded.userId)
      .single();
    
    if (error || !user) {
      throw new Error('User not found');
    }
    
    // Check if password was changed after token was issued
    const tokenPasswordTime = decoded.passwordChangedAt;
    const actualPasswordTime = user.password_changed_at 
      ? new Date(user.password_changed_at).getTime() 
      : 0;
    
    if (actualPasswordTime > tokenPasswordTime) {
      throw new Error('Token expired due to password change');
    }
    
    return user;
  } catch (error) {
    throw error;
  }
}

// Authentication middleware
async function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN
  
  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }
  
  try {
    const user = await verifyToken(token);
    req.user = user;
    next();
  } catch (error) {
    return res.status(403).json({ error: 'Invalid or expired token' });
  }
}

// Permission check middleware
function checkPermission(permissionName) {
  return async (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) {
      return res.status(401).json({ error: 'Access token required' });
    }
    
    try {
      const user = await verifyToken(token);
      
      // Check if user has the required permission
      if (!user.roles || !user.roles[permissionName]) {
        return res.status(403).json({ 
          error: 'Permission denied',
          message: `You need ${permissionName} permission to access this endpoint`
        });
      }
      
      req.user = user;
      next();
    } catch (error) {
      return res.status(403).json({ error: 'Invalid or expired token' });
    }
  };
}

// Generate secure API key
function generateApiKey() {
  return 'sk_' + crypto.randomBytes(32).toString('hex');
}

// Verify API key and get user
async function verifyApiKey(apiKey) {
  try {
    // First get the api_key record
    const { data: apiKeyRecord, error: keyError } = await supabase
      .from('api_keys')
      .select('id, user_id')
      .eq('key', apiKey)
      .single();

    if (keyError || !apiKeyRecord) {
      throw new Error('Invalid API key');
    }

    // Then get the user with role information
    const { data: user, error: userError } = await supabase
      .from('users')
      .select(`
        id,
        name,
        email,
        role_id,
        roles (
          id,
          name,
          can_post_login,
          can_get_my_user,
          can_get_users,
          can_post_products,
          can_post_products_with_image,
          can_get_bestsellers
        )
      `)
      .eq('id', apiKeyRecord.user_id)
      .single();

    if (userError || !user) {
      throw new Error('User not found');
    }

    // Update last_used_at
    await supabase
      .from('api_keys')
      .update({ last_used_at: new Date().toISOString() })
      .eq('id', apiKeyRecord.id);

    // Return user with auth method
    return {
      ...user,
      auth_method: 'api_key'
    };
  } catch (error) {
    throw error;
  }
}

// Unified authentication middleware (JWT or API key)
async function authenticate(req, res, next) {
  const authHeader = req.headers['authorization'];
  const apiKey = req.headers['x-api-key'];

  // Try API key first
  if (apiKey) {
    try {
      const user = await verifyApiKey(apiKey);
      req.user = user;
      return next();
    } catch (error) {
      return res.status(403).json({ error: 'Invalid API key' });
    }
  }

  // Try JWT token
  if (authHeader) {
    const token = authHeader.split(' ')[1];
    if (token) {
      try {
        const user = await verifyToken(token);
        req.user = { ...user, auth_method: 'jwt' };
        return next();
      } catch (error) {
        return res.status(403).json({ error: 'Invalid or expired token' });
      }
    }
  }

  return res.status(401).json({ error: 'Authentication required' });
}

// Unified permission check with both auth methods
function requirePermission(permissionName) {
  return async (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const apiKey = req.headers['x-api-key'];

    let user;

    // Try API key first
    if (apiKey) {
      try {
        user = await verifyApiKey(apiKey);
      } catch (error) {
        return res.status(403).json({ error: 'Invalid API key' });
      }
    }
    // Try JWT token
    else if (authHeader) {
      const token = authHeader.split(' ')[1];
      if (token) {
        try {
          user = await verifyToken(token);
          user.auth_method = 'jwt';
        } catch (error) {
          return res.status(403).json({ error: 'Invalid or expired token' });
        }
      }
    }

    if (!user) {
      return res.status(401).json({ error: 'Authentication required' });
    }

    // Check permission
    if (!user.roles || !user.roles[permissionName]) {
      return res.status(403).json({ 
        error: 'Permission denied',
        message: `You need ${permissionName} permission to access this endpoint`
      });
    }

    req.user = user;
    next();
  };
}

module.exports = {
  generateToken,
  verifyToken,
  authenticateToken,
  checkPermission,
  generateApiKey,
  verifyApiKey,
  authenticate,
  requirePermission
};
