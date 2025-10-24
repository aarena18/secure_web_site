const axios = require('axios');

const SHOPIFY_STORE_URL = process.env.SHOPIFY_STORE_URL;
const SHOPIFY_ACCESS_TOKEN = process.env.SHOPIFY_ACCESS_TOKEN;
const SHOPIFY_API_VERSION = process.env.SHOPIFY_API_VERSION || '2024-01';

// Create Shopify API client
const shopifyClient = axios.create({
  baseURL: `https://${SHOPIFY_STORE_URL}/admin/api/${SHOPIFY_API_VERSION}`,
  headers: {
    'X-Shopify-Access-Token': SHOPIFY_ACCESS_TOKEN,
    'Content-Type': 'application/json',
  },
});

// Create a product in Shopify
async function createProduct(name, price) {
  try {
    const response = await shopifyClient.post('/products.json', {
      product: {
        title: name,
        variants: [
          {
            price: price.toString(),
          },
        ],
      },
    });
    
    return {
      success: true,
      product: response.data.product,
      shopifyId: response.data.product.id.toString(),
    };
  } catch (error) {
    console.error('Shopify API Error:', error.response?.data || error.message);
    throw new Error(error.response?.data?.errors || 'Failed to create product in Shopify');
  }
}

module.exports = {
  createProduct,
};
