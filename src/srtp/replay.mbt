///|
/// 128-bit sliding bitmap anti-replay window (RFC 3711 §3.3.2 / RFC 6479).
pub struct ReplayWindow {
  mut initialized : Bool
  mut max_index : UInt64
  mut bitmap_lo : UInt64
  mut bitmap_hi : UInt64
}

///|
/// Create an empty 128-packet sliding replay window.
pub fn ReplayWindow::new() -> ReplayWindow {
  { initialized: false, max_index: 0UL, bitmap_lo: 0UL, bitmap_hi: 0UL, }
}

///|
/// Return true when `index` is acceptable (not previously seen and within the
/// 128-packet window behind `max_index`). Does not mutate the window.
pub fn ReplayWindow::check(self : ReplayWindow, index : UInt64) -> Bool {
  if !self.initialized {
    return true
  }
  if index > self.max_index {
    return true
  }
  let delta = self.max_index - index
  if delta >= 128UL {
    return false
  }
  let d = delta.to_int()
  if d < 64 {
    ((self.bitmap_lo >> d) & 1UL) == 0UL
  } else {
    ((self.bitmap_hi >> (d - 64)) & 1UL) == 0UL
  }
}

///|
/// Record `index` as authenticated and received, advancing the sliding window
/// when `index > max_index`.
pub fn ReplayWindow::accept(self : ReplayWindow, index : UInt64) -> Unit {
  if !self.initialized {
    self.initialized = true
    self.max_index = index
    self.bitmap_lo = 1UL
    self.bitmap_hi = 0UL
    return
  }
  if index > self.max_index {
    let shift = index - self.max_index
    if shift >= 128UL {
      self.bitmap_lo = 1UL
      self.bitmap_hi = 0UL
    } else {
      let s = shift.to_int()
      if s >= 64 {
        self.bitmap_hi = self.bitmap_lo << (s - 64)
        self.bitmap_lo = 1UL
      } else if s > 0 {
        self.bitmap_hi = (self.bitmap_hi << s) | (self.bitmap_lo >> (64 - s))
        self.bitmap_lo = (self.bitmap_lo << s) | 1UL
      }
    }
    self.max_index = index
  } else {
    let delta = self.max_index - index
    if delta >= 128UL {
      return
    }
    let d = delta.to_int()
    if d < 64 {
      self.bitmap_lo = self.bitmap_lo | (1UL << d)
    } else {
      self.bitmap_hi = self.bitmap_hi | (1UL << (d - 64))
    }
  }
}
