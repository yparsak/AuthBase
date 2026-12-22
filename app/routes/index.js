'use strict';

const express = require('express');
const { requireAuth } = require('../lib/auth');

/** Index page: redirects to the login page when not logged in. */
function createIndexRouter() {
  const router = express.Router();

  router.get('/', requireAuth, (req, res) => {
    res.render('home', { title: 'Home' });
  });

  return router;
}

module.exports = { createIndexRouter };
