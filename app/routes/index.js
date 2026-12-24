'use strict';

const express = require('express');
const { requireAuth } = require('../lib/auth');

/**
 * Index page: redirects to the login page when not logged in. With PINs enabled
 * (`pinService` set) it also shows the user's PIN status.
 */
function createIndexRouter({ pinService = null } = {}) {
  const router = express.Router();

  router.get('/', requireAuth, async (req, res) => {
    const pinStatus = pinService ? await pinService.getStatus(req.session.user.id) : null;
    res.render('home', { title: 'Home', pinStatus });
  });

  return router;
}

module.exports = { createIndexRouter };
