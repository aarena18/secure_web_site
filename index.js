require("dotenv").config();
const express = require("express");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const supabase = require("./supabaseClient");
const { generateToken, authenticateToken, checkPermission, generateApiKey, authenticate, requirePermission } = require("./auth");
const { rateLimitLogin } = require("./rateLimiter");
const { createProduct: createShopifyProduct } = require("./shopifyService");
const app = express();
const port = process.env.PORT || 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));


// --- Partie 1 : base ---
app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

app.post("/register", async (req, res) => {
  const { name, email, password } = req.body;

  if (!name || !email || !password) {
    return res.status(400).json({
      error: "All fields are required: name, email, password"
    });
  }

  try {
    // Get USER role ID (default role)
    const { data: userRole, error: roleError } = await supabase
      .from("roles")
      .select("id")
      .eq("name", "USER")
      .single();

    if (roleError || !userRole) {
      return res.status(500).json({ error: "Default role not found" });
    }

    // Hash password before storing
    const hashedPassword = await bcrypt.hash(password, 10);
    
    const { data, error } = await supabase
      .from("users")
      .insert([{ 
        name, 
        email, 
        password: hashedPassword,
        role_id: userRole.id,
        password_changed_at: new Date().toISOString()
      }])
      .select();

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    res.status(201).json({ success: true, user: { id: data[0].id, name: data[0].name, email: data[0].email } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Partie 2 : Auth ---

// POST /login - Authenticate user and return JWT token
app.post("/login", rateLimitLogin, async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: "Email and password are required" });
  }

  try {
    // Find user by email with role information
    const { data: users, error } = await supabase
      .from("users")
      .select(`
        *,
        roles (
          name,
          can_post_login
        )
      `)
      .eq("email", email);

    if (error || !users || users.length === 0) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const user = users[0];

    // Verify password
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    // Check if user has permission to login
    if (!user.roles || !user.roles.can_post_login) {
      return res.status(403).json({ 
        error: "Permission denied",
        message: "Your account does not have login permission" 
      });
    }

    // Generate JWT token with password_changed_at timestamp
    const passwordChangedAt = user.password_changed_at 
      ? new Date(user.password_changed_at).getTime() 
      : Date.now();
    
    const token = generateToken(user.id, user.email, passwordChangedAt);

    res.json({ 
      success: true, 
      token,
      user: { id: user.id, name: user.name, email: user.email }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Partie 3: Roles ---

// GET /my-user - Get current user info (protected)
app.get("/my-user", requirePermission('can_get_my_user'), (req, res) => {
  res.json({ 
    success: true, 
    user: req.user 
  });
});

// GET /users - Get all users (protected)
app.get("/users", requirePermission('can_get_users'), async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("users")
      .select("id, name, email, created_at");

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    res.json({ success: true, users: data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Partie 4 : shopify ---

// POST /products - Create a product in Shopify and save to database
app.post("/products", requirePermission('can_post_products'), async (req, res) => {
  const { name, price } = req.body;

  if (!name || !price) {
    return res.status(400).json({ 
      error: "Product name and price are required" 
    });
  }

  if (isNaN(price) || price <= 0) {
    return res.status(400).json({ 
      error: "Price must be a positive number" 
    });
  }

  try {
    // Create product in Shopify
    const shopifyResult = await createShopifyProduct(name, price);

    // Save to database
    const { data, error } = await supabase
      .from("products")
      .insert([{
        shopify_id: shopifyResult.shopifyId,
        created_by: req.user.id,
        name,
        price,
        sales_count: 0
      }])
      .select();

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    res.status(201).json({ 
      success: true, 
      product: data[0],
      shopify: shopifyResult.product
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /my-products - Get products created by current user
app.get("/my-products", authenticate, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("products")
      .select("*")
      .eq("created_by", req.user.id)
      .order('created_at', { ascending: false });

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    res.json({ success: true, products: data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /products - Get all products
app.get("/products", authenticate, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("products")
      .select(`
        *,
        users:created_by (
          id,
          name,
          email
        )
      `)
      .order('created_at', { ascending: false });

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    res.json({ success: true, products: data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(port, () => {
  console.log(`Server is running on http://localhost:${port}`);
});


// --- Partie 5 : Auth par clé API ---

// POST /api-keys - Generate new API key
app.post("/api-keys", authenticateToken, async (req, res) => {
  const { name } = req.body;

  console.log('req.user:', req.user);

  if (!name) {
    return res.status(400).json({ error: "API key name is required" });
  }

  if (!req.user || !req.user.id) {
    return res.status(401).json({ error: "User not authenticated" });
  }

  try {
    const userId = req.user.id;
    console.log('Creating API key for user ID:', userId);

    // Check if user already has an API key with this name
    const { data: existing } = await supabase
      .from("api_keys")
      .select("id")
      .eq("user_id", userId)
      .eq("name", name);

    if (existing && existing.length > 0) {
      return res.status(400).json({ error: "You already have an API key with this name" });
    }

    // Generate new API key
    const apiKey = generateApiKey();

    // Save to database
    const { data, error } = await supabase
      .from("api_keys")
      .insert([{
        user_id: userId,
        name: name,
        key: apiKey
      }])
      .select();

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    res.status(201).json({ 
      success: true, 
      apiKey: {
        id: data[0].id,
        name: data[0].name,
        key: data[0].key,
        created_at: data[0].created_at
      },
      message: "Save this key securely! You won't be able to see it again."
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api-keys - List all API keys for authenticated user
app.get("/api-keys", authenticateToken, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("api_keys")
      .select("id, name, created_at, last_used_at")
      .eq("user_id", req.user.id)
      .order('created_at', { ascending: false });

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    res.json({ 
      success: true, 
      apiKeys: data.map(key => ({
        id: key.id,
        name: key.name,
        created_at: key.created_at,
        last_used_at: key.last_used_at,
        key: '***' + key.id // Show only partial info for security
      }))
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE /api-keys/:id - Delete specific API key
app.delete("/api-keys/:id", authenticateToken, async (req, res) => {
  const { id } = req.params;

  try {
    const { data, error } = await supabase
      .from("api_keys")
      .delete()
      .eq("id", id)
      .eq("user_id", req.user.id)
      .select();

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    if (!data || data.length === 0) {
      return res.status(404).json({ error: "API key not found" });
    }

    res.json({ 
      success: true, 
      message: "API key deleted successfully" 
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Partie 6 : Webhook ---

// Middleware to verify Shopify webhook HMAC
function verifyShopifyWebhook(req, res, next) {
  const hmac = req.headers['x-shopify-hmac-sha256'];
  const body = JSON.stringify(req.body);
  const hash = crypto
    .createHmac('sha256', process.env.SHOPIFY_WEBHOOK_SECRET)
    .update(body, 'utf8')
    .digest('base64');

  if (hash === hmac) {
    next();
  } else {
    console.error('Webhook verification failed');
    res.status(401).json({ error: 'Unauthorized' });
  }
}

// POST /webhooks/shopify-sales - Handle Shopify order creation
app.post("/webhooks/shopify-sales", express.json(), verifyShopifyWebhook, async (req, res) => {
  try {
    const order = req.body;
    console.log('Received Shopify order:', order.id);

    // Process each line item in the order
    if (order.line_items && order.line_items.length > 0) {
      for (const item of order.line_items) {
        const shopifyProductId = item.product_id.toString();
        const quantity = item.quantity || 1;

        // Find product in database
        const { data: products, error: findError } = await supabase
          .from('products')
          .select('id, sales_count')
          .eq('shopify_id', shopifyProductId);

        if (findError) {
          console.error('Error finding product:', findError);
          continue;
        }

        if (products && products.length > 0) {
          const product = products[0];
          const newSalesCount = (product.sales_count || 0) + quantity;

          // Update sales count
          const { error: updateError } = await supabase
            .from('products')
            .update({ sales_count: newSalesCount })
            .eq('id', product.id);

          if (updateError) {
            console.error('Error updating sales count:', updateError);
          } else {
            console.log(`Updated product ${product.id} sales_count to ${newSalesCount}`);
          }
        }
      }
    }

    res.status(200).json({ success: true });
  } catch (err) {
    console.error('Webhook error:', err);
    res.status(500).json({ error: err.message });
  }
});

// --- Partie 7 : Premium ---

// POST /products with image support for PREMIUM users
app.post("/products/premium", requirePermission('can_post_products_with_image'), async (req, res) => {
  const { name, price, image_url } = req.body;

  if (!name || !price) {
    return res.status(400).json({ 
      error: "Product name and price are required" 
    });
  }

  if (isNaN(price) || price <= 0) {
    return res.status(400).json({ 
      error: "Price must be a positive number" 
    });
  }

  try {
    // Create product in Shopify
    const shopifyResult = await createShopifyProduct(name, price);

    // Save to database with image
    const { data, error } = await supabase
      .from("products")
      .insert([{
        shopify_id: shopifyResult.shopifyId,
        created_by: req.user.id,
        name,
        price,
        image_url: image_url || null,
        sales_count: 0
      }])
      .select();

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    res.status(201).json({ 
      success: true, 
      product: data[0],
      shopify: shopifyResult.product
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /my-bestsellers - Get user's products sorted by sales
app.get("/my-bestsellers", requirePermission('can_get_bestsellers'), async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("products")
      .select("*")
      .eq("created_by", req.user.id)
      .order('sales_count', { ascending: false });

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    res.json({ success: true, bestsellers: data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});
