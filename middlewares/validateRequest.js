/**
 * Runs a body validator function before passing control to the route handler.
 */
function validateBody(validatorFn) {
  return (req, res, next) => {
    validatorFn(req.body);
    next();
  };
}

/**
 * Runs a route-params validator function before passing control to the route handler.
 */
function validateParams(validatorFn) {
  return (req, res, next) => {
    validatorFn(req.params);
    next();
  };
}

/**
 * Runs a query-string validator function before passing control to the route handler.
 */
function validateQuery(validatorFn) {
  return (req, res, next) => {
    validatorFn(req.query);
    next();
  };
}

module.exports = {
  validateBody,
  validateParams,
  validateQuery,
};
