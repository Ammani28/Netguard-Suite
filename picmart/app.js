/**
 * PIC MART INDIA - KATHIPUDI, ANNAVARAM & KAKINADA
 * Core Application Engine & Interactive Framing Studio
 * Official Brand & Social Media Edition (@picmartindia)
 */

// Preset Sample Photos (Official catalog images)
const SAMPLE_PHOTOS = [
  {
    id: 'sample-temple',
    name: 'Annavaram Devotional',
    category: 'Spiritual',
    url: 'assets/annavaram_frame.jpg',
    caption: 'Sri Satyanarayana Swamy Sacred Souvenir Gold Frame'
  },
  {
    id: 'sample-lamp',
    name: '3D Rotating LED Lamp',
    category: 'Gifts',
    url: 'assets/led_photo_lamp.jpg',
    caption: 'Warm Glowing Cylindrical Memory Lamp'
  },
  {
    id: 'sample-spotify',
    name: 'Acrylic Song Plaque',
    category: 'Custom Gifts',
    url: 'assets/spotify_acrylic.jpg',
    caption: 'Illuminated Acrylic Song Plaque with Scannable Code'
  },
  {
    id: 'sample-showroom',
    name: 'PicMart Showroom',
    category: 'Studio',
    url: 'assets/showroom.jpg',
    caption: 'PicMart Flagship Studio at Kathipudi Main Road'
  },
  {
    id: 'sample-wedding',
    name: 'Royal Telugu Wedding',
    category: 'Wedding',
    url: 'https://images.unsplash.com/photo-1583939003579-730e3918a45a?auto=format&fit=crop&w=1000&q=80',
    caption: 'Traditional Andhra Muhurtham Portrait'
  }
];

// Frame Specifications & Pricing Multipliers
const FRAME_CATALOG = {
  teak: {
    id: 'teak',
    name: 'Artisan Teak Wood',
    borderClass: 'frame-moulding-teak',
    baseRate: 450,
    hex: '#743f16',
    desc: 'Solid hand-polished Burma teak mouldings with rich grain depth.'
  },
  gold: {
    id: 'gold',
    name: 'Antique Gold Leaf',
    borderClass: 'frame-moulding-gold',
    baseRate: 550,
    hex: '#d4af37',
    desc: 'Royal baroque golden finish, perfect for weddings & sacred deities.'
  },
  black: {
    id: 'black',
    name: 'Matte Gallery Charcoal',
    borderClass: 'frame-moulding-black',
    baseRate: 380,
    hex: '#18181b',
    desc: 'Modern minimalist studio border with satin powder coating.'
  },
  acrylic: {
    id: 'acrylic',
    name: 'Floating Acrylic Glass',
    borderClass: 'frame-moulding-acrylic',
    baseRate: 650,
    hex: '#e2e8f0',
    desc: 'Sleek frameless floating acrylic sandwich with chrome corner studs.'
  },
  oak: {
    id: 'oak',
    name: 'Scandinavian Natural Oak',
    borderClass: 'frame-moulding-oak',
    baseRate: 480,
    hex: '#c19a6b',
    desc: 'Warm organic light oak finish suited for airy modern interiors.'
  },
  rosewood: {
    id: 'rosewood',
    name: 'Regal Rosewood Velvet',
    borderClass: 'frame-moulding-rosewood',
    baseRate: 590,
    hex: '#4a1521',
    desc: 'Dark wine-red royal rosewood with vintage beveled edges.'
  }
};

// Available Sizes
const SIZES = {
  '8x10': { label: '8" × 10" (Tabletop)', w: 8, h: 10, aspect: '8/10', multiplier: 1.0, printCost: 199 },
  '10x15': { label: '10" × 15" (Classic Portrait)', w: 10, h: 15, aspect: '10/15', multiplier: 1.4, printCost: 299 },
  '12x18': { label: '12" × 18" (Living Room Masterpiece)', w: 12, h: 18, aspect: '12/18', multiplier: 1.9, printCost: 449 },
  '16x24': { label: '16" × 24" (Grand Wall Statement)', w: 16, h: 24, aspect: '16/24', multiplier: 2.7, printCost: 799 },
  '20x30': { label: '20" × 30" (Exhibition Wall)', w: 20, h: 30, aspect: '20/30', multiplier: 3.8, printCost: 1299 }
};

// Mount / Mat Board Options
const MAT_OPTIONS = {
  ivory: { id: 'ivory', name: 'Museum Ivory', class: 'mat-ivory', extra: 150 },
  black: { id: 'black', name: 'Velvet Midnight Black', class: 'mat-black', extra: 180 },
  crimson: { id: 'crimson', name: 'Royal Crimson Red', class: 'mat-crimson', extra: 200 },
  none: { id: 'none', name: 'No Mat (Full Bleed)', class: '', extra: 0 }
};

// Glazing / Glass Options
const GLAZING_OPTIONS = {
  matte: { id: 'matte', name: 'Anti-Glare Museum Matte Glass', class: 'glass-glaze-matte', extra: 250 },
  glossy: { id: 'glossy', name: 'Ultra-Clear Crystal Gloss Glass', class: 'glass-glaze-glossy', extra: 150 },
  acrylic_sheet: { id: 'acrylic_sheet', name: 'Unbreakable Polymer Glass', class: 'glass-glaze-glossy', extra: 220 }
};

// Studio State
const studioState = {
  currentPhotoUrl: SAMPLE_PHOTOS[0].url,
  currentPhotoName: SAMPLE_PHOTOS[0].name,
  selectedFrame: 'gold',
  selectedSize: '12x18',
  selectedMat: 'crimson',
  selectedGlaze: 'matte',
  orientation: 'vertical',
  quantity: 1,
  totalPrice: 0,
  targetBranch: 'kathipudi' // 'kathipudi' or 'annavaram'
};

// Official Contact Numbers & Branches
const CONTACT_CHANNELS = {
  kathipudi: {
    name: 'Kathipudi Flagship',
    phone: '+91 77998 77544',
    rawPhone: '917799877544',
    address: '6-10, 1st Floor, Main Road, Kathipudi, AP 533444'
  },
  annavaram: {
    name: 'Annavaram Branch',
    phone: '+91 77998 55699',
    rawPhone: '917799855699',
    address: 'Annavaram Temple Road Corridor, AP'
  },
  kakinada: {
    name: 'Kakinada Branch',
    phone: '+91 70133 77601',
    rawPhone: '917013377601',
    address: 'Main Commercial District, Kakinada, AP'
  },
  support: {
    phone: '+91 90144 42928',
    rawPhone: '919014442928',
    email: 'picmart.india@gmail.com'
  }
};

// Delivery Zones
const DELIVERY_ZONES = {
  kathipudi: {
    name: 'Kathipudi (Flagship Branch)',
    distance: '6-10, 1st Floor, Main Road',
    time: 'Instant Walk-in / 1-2 Hours Express',
    charge: 'FREE Store Pickup & Local Delivery',
    badge: 'Flagship Studio',
    phone: '+91 77998 77544'
  },
  annavaram: {
    name: 'Annavaram Branch & Temple Hill',
    distance: '4.5 km via NH-16 (Dedicated Branch)',
    time: 'Same-Day (2 - 3 Hours Express)',
    charge: 'FREE on orders over ₹499',
    badge: 'Official Branch Outlet',
    phone: '+91 77998 55699'
  },
  kakinada: {
    name: 'Kakinada City Hub',
    distance: '38 km (Dedicated Branch)',
    time: 'Same-Day / Next-Day Express',
    charge: 'Branch Pickup / Local Courier',
    badge: 'Official Branch Outlet',
    phone: '+91 70133 77601'
  },
  tuni: {
    name: 'Tuni & Surrounding Mandals',
    distance: '18 km via NH-16',
    time: 'Same-Day / Next-Day Delivery',
    charge: '₹40 / Free over ₹999',
    badge: 'Direct Transit',
    phone: '+91 77998 77544'
  },
  prattipadu: {
    name: 'Prattipadu / Jaggampeta',
    distance: '14 km via ADB Road',
    time: 'Same-Day / Next Morning',
    charge: '₹50 / Free over ₹999',
    badge: 'Daily Courier',
    phone: '+91 77998 77544'
  },
  pithapuram: {
    name: 'Pithapuram / Gollaprolu',
    distance: '24 km',
    time: 'Next Day Safe Transit',
    charge: '₹60 / Free over ₹1499',
    badge: 'Secure Fragile Shipping',
    phone: '+91 77998 77544'
  }
};

// Gallery Items with Real Instagram & Product Images
const GALLERY_ITEMS = [
  {
    title: 'Sri Satyanarayana Swamy Golden Frame',
    category: 'devotional',
    badge: 'Annavaram Special',
    dimensions: '16" × 24" Antique Gold Leaf',
    image: 'assets/annavaram_frame.jpg',
    desc: 'Grand gold foil devotional frame crafted for Annavaram pilgrims with red velvet mount.'
  },
  {
    title: 'Custom 3D Rotating LED Photo Lamp',
    category: 'gifts',
    badge: 'Instagram Trending',
    dimensions: '360° Motorized Ambient Light',
    image: 'assets/led_photo_lamp.jpg',
    desc: 'Trending rotating cylinder lamp with warm LED illumination on a solid wood base.'
  },
  {
    title: 'Illuminated Spotify Song Plaque',
    category: 'gifts',
    badge: 'Custom Plaque',
    dimensions: 'Laser-Engraved Clear Acrylic',
    image: 'assets/spotify_acrylic.jpg',
    desc: 'Clear acrylic music plaque with scannable Spotify code, couple photo, and illuminated base.'
  },
  {
    title: 'PicMart Flagship Studio Showroom',
    category: 'studio',
    badge: 'Kathipudi 1st Floor',
    dimensions: 'Showroom & Framing Lab',
    image: 'assets/showroom.jpg',
    desc: 'Our flagship studio at 6-10 Main Road, Kathipudi featuring hundreds of moulding profiles.'
  },
  {
    title: 'Telugu Wedding Muhurtham Portrait',
    category: 'weddings',
    badge: 'Bespoke Teak',
    dimensions: '20" × 30" Teak Moulding',
    image: 'https://images.unsplash.com/photo-1583939003579-730e3918a45a?auto=format&fit=crop&w=800&q=80',
    desc: 'Grand bridal portrait with triple archival mount and anti-glare museum glass.'
  },
  {
    title: 'Designer Backlit Smart LED Mirror',
    category: 'mirrors',
    badge: 'Wall Art',
    dimensions: '24" × 36" Touch Dimmer',
    image: 'https://images.unsplash.com/photo-1618221195710-dd6b41faaea6?auto=format&fit=crop&w=800&q=80',
    desc: 'Warm ambient LED backlit wall mirror with bevelled distortion-free Saint-Gobain glass.'
  },
  {
    title: 'Royal Lay-Flat Karizma Wedding Album',
    category: 'albums',
    badge: 'Heirloom Velvet',
    dimensions: '12" × 36" Open Spread',
    image: 'https://images.unsplash.com/photo-1544816155-12df9643f363?auto=format&fit=crop&w=800&q=80',
    desc: 'Hand-bound Italian leatherette cover with metallic page gilding and custom briefcase.'
  },
  {
    title: 'Golden Jubilee Family Collage Frame',
    category: 'collage',
    badge: 'Multi-Aperture',
    dimensions: '18" × 24" 9-Window Grid',
    image: 'https://images.unsplash.com/photo-1511895426328-dc8714191300?auto=format&fit=crop&w=800&q=80',
    desc: 'Custom multi-window mat board celebrating generations of family warmth.'
  }
];

// Initialize on DOM Ready
document.addEventListener('DOMContentLoaded', () => {
  initIcons();
  initTheme();
  initStudio();
  initGallery();
  initDeliveryCalculator();
  initFaqAccordion();
  initOrderModal();
  updateCalculation();
});

function initIcons() {
  if (window.lucide) {
    window.lucide.createIcons();
  }
}

function initTheme() {
  const themeToggle = document.getElementById('theme-toggle-btn');
  const isDark = localStorage.getItem('picmart-theme') !== 'light';
  
  if (!isDark) {
    document.body.classList.add('theme-light');
  }

  if (themeToggle) {
    themeToggle.addEventListener('click', () => {
      document.body.classList.toggle('theme-light');
      const lightActive = document.body.classList.contains('theme-light');
      localStorage.setItem('picmart-theme', lightActive ? 'light' : 'dark');
      initIcons();
    });
  }
}

function initStudio() {
  renderSampleThumbnails();
  renderFrameOptions();
  renderSizeOptions();
  renderMatOptions();
  renderGlazingOptions();
  setupImageUploader();
  setupOrientationSwitch();
  updateStudioCanvas();

  const btnDownload = document.getElementById('btn-download-preview');
  if (btnDownload) {
    btnDownload.addEventListener('click', downloadMockup);
  }

  const btnWhatsApp = document.getElementById('btn-order-whatsapp');
  if (btnWhatsApp) {
    btnWhatsApp.addEventListener('click', sendStudioWhatsAppOrder);
  }
}

function renderSampleThumbnails() {
  const container = document.getElementById('sample-photos-row');
  if (!container) return;

  container.innerHTML = SAMPLE_PHOTOS.map(sample => `
    <button 
      class="sample-photo-chip group relative rounded-xl overflow-hidden border-2 transition-all flex-shrink-0 w-20 h-20 ${studioState.currentPhotoUrl === sample.url ? 'border-amber-400 ring-2 ring-amber-400/40' : 'border-[#1b2e4b] hover:border-slate-500'}"
      data-url="${sample.url}"
      data-name="${sample.name}"
      title="${sample.caption}"
    >
      <img src="${sample.url}" alt="${sample.name}" class="w-full h-full object-cover transition-transform group-hover:scale-110">
      <div class="absolute inset-0 bg-gradient-to-t from-black/85 via-transparent to-transparent flex items-end p-1">
        <span class="text-[9px] font-medium text-white truncate w-full text-center">${sample.name.split(' ')[0]}</span>
      </div>
    </button>
  `).join('');

  container.querySelectorAll('.sample-photo-chip').forEach(btn => {
    btn.addEventListener('click', () => {
      studioState.currentPhotoUrl = btn.getAttribute('data-url');
      studioState.currentPhotoName = btn.getAttribute('data-name');
      renderSampleThumbnails();
      updateStudioCanvas();
      showToast(`Selected "${studioState.currentPhotoName}"`);
    });
  });
}

function renderFrameOptions() {
  const container = document.getElementById('frame-options-grid');
  if (!container) return;

  container.innerHTML = Object.values(FRAME_CATALOG).map(f => {
    const isSelected = studioState.selectedFrame === f.id;
    return `
      <div 
        class="frame-selector-card p-3 rounded-xl border transition-all cursor-pointer flex flex-col justify-between ${isSelected ? 'border-amber-400 bg-amber-400/10 shadow-lg shadow-amber-400/10' : 'border-[#1b2e4b] bg-[#0c1524] hover:border-amber-400/40'}"
        data-frame-id="${f.id}"
      >
        <div class="flex items-center gap-2.5 mb-1.5">
          <div class="w-5 h-5 rounded-full border border-white/20 shadow" style="background-color: ${f.hex};"></div>
          <span class="font-semibold text-xs text-slate-200">${f.name}</span>
        </div>
        <p class="text-[11px] text-slate-400 line-clamp-2 mb-2">${f.desc}</p>
        <div class="flex justify-between items-center text-[10px]">
          <span class="text-amber-400 font-mono font-medium">From ₹${f.baseRate}</span>
          <span class="text-xs ${isSelected ? 'text-amber-400 font-bold' : 'text-slate-500'}">${isSelected ? '✓ Selected' : 'Select'}</span>
        </div>
      </div>
    `;
  }).join('');

  container.querySelectorAll('.frame-selector-card').forEach(card => {
    card.addEventListener('click', () => {
      studioState.selectedFrame = card.getAttribute('data-frame-id');
      renderFrameOptions();
      updateStudioCanvas();
      updateCalculation();
    });
  });
}

function renderSizeOptions() {
  const container = document.getElementById('size-options-grid');
  if (!container) return;

  container.innerHTML = Object.entries(SIZES).map(([key, s]) => {
    const isSelected = studioState.selectedSize === key;
    return `
      <button 
        class="size-button py-2.5 px-3 rounded-lg border text-left transition-all ${isSelected ? 'border-amber-400 bg-amber-400/15 text-white shadow-md' : 'border-[#1b2e4b] bg-[#0c1524] text-slate-300 hover:border-slate-600'}"
        data-size-key="${key}"
      >
        <div class="font-medium text-xs text-slate-100">${s.label}</div>
        <div class="text-[10px] text-amber-400/90 font-mono mt-0.5">Approx. ₹${Math.round(FRAME_CATALOG[studioState.selectedFrame].baseRate * s.multiplier + s.printCost)}</div>
      </button>
    `;
  }).join('');

  container.querySelectorAll('.size-button').forEach(btn => {
    btn.addEventListener('click', () => {
      studioState.selectedSize = btn.getAttribute('data-size-key');
      renderSizeOptions();
      updateStudioCanvas();
      updateCalculation();
    });
  });
}

function renderMatOptions() {
  const container = document.getElementById('mat-options-grid');
  if (!container) return;

  container.innerHTML = Object.values(MAT_OPTIONS).map(m => {
    const isSelected = studioState.selectedMat === m.id;
    return `
      <button 
        class="mat-button py-2 px-3 rounded-lg border text-xs font-medium flex items-center justify-between transition-all ${isSelected ? 'border-amber-400 bg-amber-400/15 text-white' : 'border-[#1b2e4b] bg-[#0c1524] text-slate-400 hover:border-slate-600'}"
        data-mat-id="${m.id}"
      >
        <span>${m.name}</span>
        <span class="font-mono text-[10px] text-amber-400">${m.extra > 0 ? `+₹${m.extra}` : 'Included'}</span>
      </button>
    `;
  }).join('');

  container.querySelectorAll('.mat-button').forEach(btn => {
    btn.addEventListener('click', () => {
      studioState.selectedMat = btn.getAttribute('data-mat-id');
      renderMatOptions();
      updateStudioCanvas();
      updateCalculation();
    });
  });
}

function renderGlazingOptions() {
  const container = document.getElementById('glaze-options-grid');
  if (!container) return;

  container.innerHTML = Object.values(GLAZING_OPTIONS).map(g => {
    const isSelected = studioState.selectedGlaze === g.id;
    return `
      <button 
        class="glaze-button py-2 px-3 rounded-lg border text-xs font-medium flex items-center justify-between transition-all ${isSelected ? 'border-amber-400 bg-amber-400/15 text-white' : 'border-[#1b2e4b] bg-[#0c1524] text-slate-400 hover:border-slate-600'}"
        data-glaze-id="${g.id}"
      >
        <span>${g.name}</span>
        <span class="font-mono text-[10px] text-amber-400">+₹${g.extra}</span>
      </button>
    `;
  }).join('');

  container.querySelectorAll('.glaze-button').forEach(btn => {
    btn.addEventListener('click', () => {
      studioState.selectedGlaze = btn.getAttribute('data-glaze-id');
      renderGlazingOptions();
      updateStudioCanvas();
      updateCalculation();
    });
  });
}

function setupOrientationSwitch() {
  const btnPortrait = document.getElementById('btn-orient-portrait');
  const btnLandscape = document.getElementById('btn-orient-landscape');

  if (btnPortrait && btnLandscape) {
    btnPortrait.addEventListener('click', () => {
      studioState.orientation = 'vertical';
      btnPortrait.classList.add('bg-amber-400', 'text-slate-950');
      btnPortrait.classList.remove('bg-slate-800', 'text-slate-300');
      btnLandscape.classList.remove('bg-amber-400', 'text-slate-950');
      btnLandscape.classList.add('bg-slate-800', 'text-slate-300');
      updateStudioCanvas();
    });

    btnLandscape.addEventListener('click', () => {
      studioState.orientation = 'horizontal';
      btnLandscape.classList.add('bg-amber-400', 'text-slate-950');
      btnLandscape.classList.remove('bg-slate-800', 'text-slate-300');
      btnPortrait.classList.remove('bg-amber-400', 'text-slate-950');
      btnPortrait.classList.add('bg-slate-800', 'text-slate-300');
      updateStudioCanvas();
    });
  }
}

function setupImageUploader() {
  const uploadInput = document.getElementById('studio-file-upload');
  const dropZone = document.getElementById('studio-dropzone');

  if (!uploadInput) return;

  uploadInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (file) {
      handleUploadedFile(file);
    }
  });

  if (dropZone) {
    dropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropZone.classList.add('border-amber-400', 'bg-amber-400/10');
    });
    dropZone.addEventListener('dragleave', () => {
      dropZone.classList.remove('border-amber-400', 'bg-amber-400/10');
    });
    dropZone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropZone.classList.remove('border-amber-400', 'bg-amber-400/10');
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        handleUploadedFile(e.dataTransfer.files[0]);
      }
    });
  }
}

function handleUploadedFile(file) {
  if (!file.type.startsWith('image/')) {
    alert('Please upload a valid image file (JPG, PNG, WebP).');
    return;
  }
  const reader = new FileReader();
  reader.onload = (e) => {
    studioState.currentPhotoUrl = e.target.result;
    studioState.currentPhotoName = file.name;
    updateStudioCanvas();
    showToast(`Loaded "${file.name}" into Framing Studio!`);
  };
  reader.readAsDataURL(file);
}

function updateStudioCanvas() {
  const frameContainer = document.getElementById('live-frame-stage');
  const matContainer = document.getElementById('live-mat-stage');
  const photoElem = document.getElementById('live-photo-preview');
  const glassOverlay = document.getElementById('live-glass-layer');

  if (!frameContainer || !photoElem) return;

  const frameInfo = FRAME_CATALOG[studioState.selectedFrame];
  const matInfo = MAT_OPTIONS[studioState.selectedMat];
  const glazeInfo = GLAZING_OPTIONS[studioState.selectedGlaze];
  const sizeInfo = SIZES[studioState.selectedSize];

  Object.values(FRAME_CATALOG).forEach(f => {
    frameContainer.classList.remove(f.borderClass);
  });
  frameContainer.classList.add(frameInfo.borderClass);

  const isLandscape = studioState.orientation === 'horizontal';
  const widthRatio = isLandscape ? Math.max(sizeInfo.w, sizeInfo.h) : Math.min(sizeInfo.w, sizeInfo.h);
  const heightRatio = isLandscape ? Math.min(sizeInfo.w, sizeInfo.h) : Math.max(sizeInfo.w, sizeInfo.h);
  frameContainer.style.aspectRatio = `${widthRatio} / ${heightRatio}`;

  if (matContainer) {
    Object.values(MAT_OPTIONS).forEach(m => {
      if (m.class) matContainer.classList.remove(m.class);
    });
    if (matInfo.id !== 'none') {
      matContainer.classList.add(matInfo.class);
      matContainer.style.padding = '22px';
    } else {
      matContainer.style.padding = '0px';
    }
  }

  if (glassOverlay) {
    Object.values(GLAZING_OPTIONS).forEach(g => {
      glassOverlay.classList.remove(g.class);
    });
    glassOverlay.classList.add(glazeInfo.class);
  }

  photoElem.src = studioState.currentPhotoUrl;
}

function updateCalculation() {
  const frameInfo = FRAME_CATALOG[studioState.selectedFrame];
  const sizeInfo = SIZES[studioState.selectedSize];
  const matInfo = MAT_OPTIONS[studioState.selectedMat];
  const glazeInfo = GLAZING_OPTIONS[studioState.selectedGlaze];

  const frameCost = Math.round(frameInfo.baseRate * sizeInfo.multiplier);
  const matCost = matInfo.extra;
  const glassCost = glazeInfo.extra;
  const printCost = sizeInfo.printCost;
  const craftLabor = 150;

  const singleTotal = frameCost + matCost + glassCost + printCost + craftLabor;
  const grandTotal = singleTotal * studioState.quantity;
  studioState.totalPrice = grandTotal;

  const elTotal = document.getElementById('studio-price-total');
  const elBreakdown = document.getElementById('studio-price-breakdown');
  const elSpecSummary = document.getElementById('studio-specs-summary');

  if (elTotal) {
    elTotal.textContent = `₹${grandTotal.toLocaleString('en-IN')}`;
  }

  if (elBreakdown) {
    elBreakdown.innerHTML = `
      <div class="flex justify-between py-1 border-b border-slate-800/80">
        <span class="text-slate-400">Custom Frame Moulding (${frameInfo.name})</span>
        <span class="text-slate-200 font-mono">₹${frameCost}</span>
      </div>
      <div class="flex justify-between py-1 border-b border-slate-800/80">
        <span class="text-slate-400">Archival Fine Art Print (${sizeInfo.label})</span>
        <span class="text-slate-200 font-mono">₹${printCost}</span>
      </div>
      <div class="flex justify-between py-1 border-b border-slate-800/80">
        <span class="text-slate-400">Mat Board (${matInfo.name})</span>
        <span class="text-slate-200 font-mono">${matCost > 0 ? '₹' + matCost : 'Included'}</span>
      </div>
      <div class="flex justify-between py-1 border-b border-slate-800/80">
        <span class="text-slate-400">Glaze Finish (${glazeInfo.name})</span>
        <span class="text-slate-200 font-mono">₹${glassCost}</span>
      </div>
      <div class="flex justify-between py-1 text-amber-400/90 font-medium">
        <span>Hardware & Hand-Assembly</span>
        <span class="font-mono">₹${craftLabor}</span>
      </div>
    `;
  }

  if (elSpecSummary) {
    elSpecSummary.textContent = `${sizeInfo.label} • ${frameInfo.name} • ${matInfo.name} • ${glazeInfo.name}`;
  }
}

function downloadMockup() {
  const photo = document.getElementById('live-photo-preview');
  if (!photo) return;

  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d');

  const targetWidth = 1000;
  const isLandscape = studioState.orientation === 'horizontal';
  const sizeInfo = SIZES[studioState.selectedSize];
  const aspect = isLandscape ? (sizeInfo.h / sizeInfo.w) : (sizeInfo.w / sizeInfo.h);
  const targetHeight = Math.round(targetWidth / aspect);

  canvas.width = targetWidth;
  canvas.height = targetHeight;

  ctx.fillStyle = '#070c16';
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  const frameThickness = 48;
  const matBorder = studioState.selectedMat !== 'none' ? 44 : 0;

  ctx.fillStyle = FRAME_CATALOG[studioState.selectedFrame].hex;
  ctx.fillRect(40, 40, canvas.width - 80, canvas.height - 80);

  if (matBorder > 0) {
    ctx.fillStyle = studioState.selectedMat === 'black' ? '#121822' : (studioState.selectedMat === 'crimson' ? '#4a0d18' : '#f7f5ed');
    ctx.fillRect(40 + frameThickness, 40 + frameThickness, canvas.width - 80 - (frameThickness * 2), canvas.height - 80 - (frameThickness * 2));
  }

  const imgAreaX = 40 + frameThickness + matBorder;
  const imgAreaY = 40 + frameThickness + matBorder;
  const imgAreaW = canvas.width - (imgAreaX * 2);
  const imgAreaH = canvas.height - (imgAreaY * 2);

  const imgObj = new Image();
  imgObj.crossOrigin = 'anonymous';
  imgObj.onload = () => {
    ctx.drawImage(imgObj, imgAreaX, imgAreaY, imgAreaW, imgAreaH);

    const gradient = ctx.createLinearGradient(0, 0, canvas.width, canvas.height);
    gradient.addColorStop(0, 'rgba(255, 255, 255, 0.15)');
    gradient.addColorStop(0.3, 'rgba(255, 255, 255, 0.02)');
    gradient.addColorStop(0.6, 'transparent');
    ctx.fillStyle = gradient;
    ctx.fillRect(imgAreaX, imgAreaY, imgAreaW, imgAreaH);

    ctx.fillStyle = '#d4af37';
    ctx.font = 'bold 18px "Cinzel", serif';
    ctx.fillText('PICMART INDIA • KATHIPUDI | ANNAVARAM | KAKINADA', 60, canvas.height - 18);

    const link = document.createElement('a');
    link.download = `PicMartIndia-${studioState.selectedFrame}-${Date.now()}.png`;
    link.href = canvas.toDataURL('image/png');
    link.click();
    showToast('High-Resolution Frame Mockup downloaded!');
  };
  imgObj.src = photo.src;
}

function sendStudioWhatsAppOrder() {
  const frameInfo = FRAME_CATALOG[studioState.selectedFrame];
  const sizeInfo = SIZES[studioState.selectedSize];
  const matInfo = MAT_OPTIONS[studioState.selectedMat];
  const glazeInfo = GLAZING_OPTIONS[studioState.selectedGlaze];
  
  const branchTarget = studioState.targetBranch === 'annavaram' 
    ? CONTACT_CHANNELS.annavaram 
    : CONTACT_CHANNELS.kathipudi;

  const text = 
`*NEW ORDER FROM PICMART WEBSITE (@picmartindia)*
--------------------------------------------
📍 *Branch Destination:* ${branchTarget.name}
🖼️ *Frame Moulding:* ${frameInfo.name}
📏 *Dimensions:* ${sizeInfo.label} (${studioState.orientation.toUpperCase()})
🎨 *Mat Board:* ${matInfo.name}
✨ *Glass Finish:* ${glazeInfo.name}
💰 *Estimated Price:* ₹${studioState.totalPrice.toLocaleString('en-IN')}

📸 *Photo Status:* I have my photo ready to send you here on WhatsApp.

Please confirm order details and delivery!`;

  const encoded = encodeURIComponent(text);
  const waUrl = `https://wa.me/${branchTarget.rawPhone}?text=${encoded}`;
  window.open(waUrl, '_blank');
}

function initGallery() {
  const grid = document.getElementById('gallery-cards-grid');
  const filterButtons = document.querySelectorAll('.gallery-filter-btn');

  if (!grid) return;

  function render(category = 'all') {
    const filtered = category === 'all' 
      ? GALLERY_ITEMS 
      : GALLERY_ITEMS.filter(item => item.category === category);

    grid.innerHTML = filtered.map(item => `
      <div class="gallery-card group relative bg-[#0c1524] rounded-2xl overflow-hidden border border-[#1b2e4b] hover:border-amber-400/50 shadow-xl transition-all cursor-pointer" data-img="${item.image}" data-title="${item.title}" data-desc="${item.desc}">
        <div class="aspect-[4/3] w-full overflow-hidden relative">
          <img src="${item.image}" alt="${item.title}" class="w-full h-full object-cover transition-transform duration-500 group-hover:scale-105" loading="lazy">
          <div class="absolute top-3 left-3">
            <span class="px-2.5 py-1 rounded-full text-[11px] font-semibold tracking-wide bg-black/75 backdrop-blur-md text-amber-300 border border-amber-400/30">${item.badge}</span>
          </div>
          <div class="gallery-overlay absolute inset-0 bg-gradient-to-t from-[#070c16] via-[#070c16]/50 to-transparent opacity-0 transition-opacity duration-300 flex items-end p-5">
            <div>
              <span class="text-xs text-amber-400 font-mono tracking-wider">${item.dimensions}</span>
              <h4 class="text-base font-bold text-white mt-1">${item.title}</h4>
              <p class="text-xs text-slate-300 mt-1 line-clamp-2">${item.desc}</p>
              <div class="mt-3 inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400">
                <span>View Full Quality</span>
                <i data-lucide="arrow-up-right" class="w-3.5 h-3.5"></i>
              </div>
            </div>
          </div>
        </div>
        <div class="p-4 border-t border-[#1b2e4b]/70 flex items-center justify-between">
          <div>
            <h5 class="text-sm font-semibold text-slate-100 group-hover:text-amber-400 transition-colors">${item.title}</h5>
            <span class="text-xs text-slate-400">${item.dimensions}</span>
          </div>
          <button class="p-2 rounded-lg bg-slate-800 hover:bg-amber-400 hover:text-slate-950 text-slate-300 transition-colors" title="Customize this style">
            <i data-lucide="sliders" class="w-4 h-4"></i>
          </button>
        </div>
      </div>
    `).join('');

    initIcons();

    grid.querySelectorAll('.gallery-card').forEach(card => {
      card.addEventListener('click', () => {
        openLightbox(
          card.getAttribute('data-img'),
          card.getAttribute('data-title'),
          card.getAttribute('data-desc')
        );
      });
    });
  }

  filterButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      filterButtons.forEach(b => {
        b.classList.remove('bg-amber-400', 'text-slate-950', 'font-semibold');
        b.classList.add('bg-[#0c1524]', 'text-slate-300');
      });
      btn.classList.add('bg-amber-400', 'text-slate-950', 'font-semibold');
      btn.classList.remove('bg-[#0c1524]', 'text-slate-300');

      render(btn.getAttribute('data-category'));
    });
  });

  render('all');
}

function openLightbox(imgUrl, title, desc) {
  const modal = document.getElementById('lightbox-modal');
  const imgElem = document.getElementById('lightbox-img');
  const titleElem = document.getElementById('lightbox-title');
  const descElem = document.getElementById('lightbox-desc');

  if (!modal) return;

  imgElem.src = imgUrl;
  titleElem.textContent = title;
  descElem.textContent = desc;

  modal.classList.remove('hidden');
  document.body.style.overflow = 'hidden';
}

function closeLightbox() {
  const modal = document.getElementById('lightbox-modal');
  if (modal) {
    modal.classList.add('hidden');
    document.body.style.overflow = '';
  }
}

function initDeliveryCalculator() {
  const selector = document.getElementById('delivery-zone-select');
  const resultCard = document.getElementById('delivery-zone-result');

  if (!selector || !resultCard) return;

  selector.innerHTML = Object.entries(DELIVERY_ZONES).map(([key, zone]) => `
    <option value="${key}">${zone.name}</option>
  `).join('');

  function updateZone(key) {
    const zone = DELIVERY_ZONES[key] || DELIVERY_ZONES.kathipudi;
    resultCard.innerHTML = `
      <div class="flex items-start justify-between">
        <div>
          <span class="inline-block px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-amber-400/20 text-amber-300 border border-amber-400/30 mb-2">${zone.badge}</span>
          <h4 class="text-lg font-bold text-white">${zone.name}</h4>
          <p class="text-xs text-slate-400 mt-0.5">${zone.distance}</p>
        </div>
        <div class="text-right">
          <span class="text-xs font-semibold text-emerald-400 block">${zone.charge}</span>
          <span class="text-sm font-bold text-amber-400 block mt-1">${zone.time}</span>
        </div>
      </div>
      <div class="mt-4 pt-4 border-t border-[#1b2e4b] flex items-center justify-between text-xs text-slate-300">
        <span class="flex items-center gap-1.5">
          <i data-lucide="shield-check" class="w-4 h-4 text-amber-400"></i>
          Bubble-wrapped & wooden shock-proof packaging
        </span>
        <a href="https://wa.me/${zone.phone.replace(/[^0-9]/g, '')}?text=Hello%20PicMart,%20I%20want%20to%20order%20a%20frame%20for%20delivery%20in%20${encodeURIComponent(zone.name)}" target="_blank" class="text-amber-400 hover:underline font-medium">WhatsApp ${zone.name.split(' ')[0]} Branch →</a>
      </div>
    `;
    initIcons();
  }

  selector.addEventListener('change', (e) => {
    updateZone(e.target.value);
  });

  updateZone('kathipudi');
}

function initFaqAccordion() {
  const faqItems = document.querySelectorAll('.faq-accordion-item');
  faqItems.forEach(item => {
    const trigger = item.querySelector('.faq-trigger');
    const content = item.querySelector('.faq-content');
    const icon = item.querySelector('.faq-chevron');

    if (trigger && content) {
      trigger.addEventListener('click', () => {
        const isOpen = !content.classList.contains('hidden');
        document.querySelectorAll('.faq-content').forEach(c => c.classList.add('hidden'));
        document.querySelectorAll('.faq-chevron').forEach(i => i.style.transform = 'rotate(0deg)');

        if (!isOpen) {
          content.classList.remove('hidden');
          if (icon) icon.style.transform = 'rotate(180deg)';
        }
      });
    }
  });
}

function initOrderModal() {
  const openButtons = document.querySelectorAll('.btn-open-quote-modal');
  const modal = document.getElementById('quote-modal');
  const closeBtn = document.getElementById('btn-close-quote-modal');
  const form = document.getElementById('quote-inquiry-form');

  if (!modal) return;

  openButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      modal.classList.remove('hidden');
      document.body.style.overflow = 'hidden';
    });
  });

  if (closeBtn) {
    closeBtn.addEventListener('click', () => {
      modal.classList.add('hidden');
      document.body.style.overflow = '';
    });
  }

  if (form) {
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const name = document.getElementById('modal-cust-name').value;
      const phone = document.getElementById('modal-cust-phone').value;
      const branch = document.getElementById('modal-cust-branch').value;
      const service = document.getElementById('modal-cust-service').value;
      const message = document.getElementById('modal-cust-message').value;

      const targetRaw = branch === 'annavaram' ? CONTACT_CHANNELS.annavaram.rawPhone : CONTACT_CHANNELS.kathipudi.rawPhone;

      const waMsg = `*INQUIRY FROM PICMART WEBSITE (@picmartindia)*\nName: ${name}\nPhone: ${phone}\nPreferred Branch: ${branch.toUpperCase()}\nProduct / Service: ${service}\nMessage: ${message}`;
      const waUrl = `https://wa.me/${targetRaw}?text=${encodeURIComponent(waMsg)}`;
      
      window.open(waUrl, '_blank');
      modal.classList.add('hidden');
      document.body.style.overflow = '';
      showToast('Redirecting to PicMart WhatsApp for instant reply!');
    });
  }
}

function showToast(message) {
  let toast = document.getElementById('picmart-toast');
  if (!toast) {
    toast = document.createElement('div');
    toast.id = 'picmart-toast';
    toast.className = 'fixed bottom-6 right-6 z-50 px-5 py-3 rounded-xl bg-[#0c1524] border border-amber-400/50 text-white text-sm shadow-2xl flex items-center gap-3 transition-all duration-300 transform translate-y-10 opacity-0';
    document.body.appendChild(toast);
  }
  toast.innerHTML = `
    <div class="w-2 h-2 rounded-full bg-amber-400 animate-ping"></div>
    <span class="font-medium">${message}</span>
  `;
  toast.classList.remove('translate-y-10', 'opacity-0');
  setTimeout(() => {
    toast.classList.add('translate-y-10', 'opacity-0');
  }, 3500);
}

window.closeLightbox = closeLightbox;
