import noCodeComments from './rules/no-code-comments.js';
import noDirectUsecasePrimitives from './rules/no-direct-usecase-primitives.js';

import v7ExecutorCapabilityBoundary from './rules/v7-executor-capability-boundary.js';

export default {
  rules: {
    'no-code-comments': noCodeComments,
    'no-direct-usecase-primitives': noDirectUsecasePrimitives,
    'v7-executor-capability-boundary': v7ExecutorCapabilityBoundary
  }
};
