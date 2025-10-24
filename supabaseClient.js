const { createClient } = require("@supabase/supabase-js");

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_KEY;

if (!supabaseUrl || !supabaseKey) {
  // Export a minimal stub that will throw on use to make errors clear if env vars are missing
  module.exports = {
    from: () => ({
      error: new Error(
        "Supabase not configured. Set SUPABASE_URL and SUPABASE_KEY in env."
      ),
    }),
  };
} else {
  const supabase = createClient(supabaseUrl, supabaseKey);
  module.exports = supabase;
}
