use std::sync::{Arc, Mutex};

use winit::application::ApplicationHandler;
use winit::event::{ElementState, MouseButton, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{KeyCode, PhysicalKey};
use winit::platform::windows::EventLoopBuilderExtWindows;
use winit::window::{Window, WindowId};

#[must_use]
pub fn encode_bmp(width: usize, height: usize, pitch: usize, bytes: &[u8]) -> Vec<u8> {
    let row_bytes = width * 4;
    let pixel_data_size = row_bytes * height;
    let file_header_size = 14;
    let info_header_size = 40;
    let data_offset = file_header_size + info_header_size;
    let file_size = data_offset + pixel_data_size;

    let mut out = Vec::with_capacity(file_size);
    out.extend_from_slice(b"BM");
    #[allow(
        clippy::cast_possible_truncation,
        reason = "BMP stores the file size in a 32-bit field; frame dimensions are u32 guest scanout sizes, so the product stays within the format"
    )]
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    #[allow(
        clippy::cast_possible_truncation,
        reason = "data_offset is the constant 14 + 40 = 54"
    )]
    out.extend_from_slice(&(data_offset as u32).to_le_bytes());
    #[allow(
        clippy::cast_possible_truncation,
        reason = "info_header_size is the constant 40"
    )]
    out.extend_from_slice(&(info_header_size as u32).to_le_bytes());
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "BMP stores width as a signed 32-bit field; width is a u32 guest scanout size widened to usize"
    )]
    out.extend_from_slice(&(width as i32).to_le_bytes());
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "BMP stores height as a signed 32-bit field; height is a u32 guest scanout size widened to usize"
    )]
    out.extend_from_slice(&(height as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    #[allow(
        clippy::cast_possible_truncation,
        reason = "BMP stores the pixel data size in a 32-bit field; same bound as the file size above"
    )]
    out.extend_from_slice(&(pixel_data_size as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for row in (0..height).rev() {
        let row_start = row * pitch;
        let row_end = row_start + row_bytes;
        if let Some(row_bytes_slice) = bytes.get(row_start..row_end) {
            out.extend_from_slice(row_bytes_slice);
        } else {
            out.extend(std::iter::repeat_n(0u8, row_bytes));
        }
    }
    out
}

#[must_use]
pub fn count_pixel_stats(
    width: usize,
    height: usize,
    pitch: usize,
    bytes: &[u8],
) -> (usize, usize) {
    let mut non_black_pixels = 0usize;
    let mut distinct_colors = std::collections::HashSet::new();
    for row in 0..height {
        let row_start = row * pitch;
        for col in 0..width {
            let px_start = row_start + col * 4;
            let Some(px) = bytes.get(px_start..px_start + 4) else {
                continue;
            };
            if px[0] != 0 || px[1] != 0 || px[2] != 0 {
                non_black_pixels += 1;
            }
            if distinct_colors.len() < 64 {
                distinct_colors.insert([px[0], px[1], px[2], px[3]]);
            }
        }
    }
    (non_black_pixels, distinct_colors.len())
}

pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bytes: Vec<u8>,
}

pub enum InputSignal {
    Key(u16, i32),
    Rel(u16, i32),
    RelMotion(i32, i32),
}

fn winit_keycode_to_evdev(key: KeyCode) -> Option<u16> {
    #[allow(clippy::wildcard_imports)]
    use line_common_linux::*;
    Some(match key {
        KeyCode::Escape => KEY_ESC,
        KeyCode::Digit1 => KEY_1,
        KeyCode::Digit2 => KEY_2,
        KeyCode::Digit3 => KEY_3,
        KeyCode::Digit4 => KEY_4,
        KeyCode::Digit5 => KEY_5,
        KeyCode::Digit6 => KEY_6,
        KeyCode::Digit7 => KEY_7,
        KeyCode::Digit8 => KEY_8,
        KeyCode::Digit9 => KEY_9,
        KeyCode::Digit0 => KEY_0,
        KeyCode::Minus => KEY_MINUS,
        KeyCode::Equal => KEY_EQUAL,
        KeyCode::Backspace => KEY_BACKSPACE,
        KeyCode::Tab => KEY_TAB,
        KeyCode::KeyQ => KEY_Q,
        KeyCode::KeyW => KEY_W,
        KeyCode::KeyE => KEY_E,
        KeyCode::KeyR => KEY_R,
        KeyCode::KeyT => KEY_T,
        KeyCode::KeyY => KEY_Y,
        KeyCode::KeyU => KEY_U,
        KeyCode::KeyI => KEY_I,
        KeyCode::KeyO => KEY_O,
        KeyCode::KeyP => KEY_P,
        KeyCode::BracketLeft => KEY_LEFTBRACE,
        KeyCode::BracketRight => KEY_RIGHTBRACE,
        KeyCode::Enter => KEY_ENTER,
        KeyCode::ControlLeft => KEY_LEFTCTRL,
        KeyCode::KeyA => KEY_A,
        KeyCode::KeyS => KEY_S,
        KeyCode::KeyD => KEY_D,
        KeyCode::KeyF => KEY_F,
        KeyCode::KeyG => KEY_G,
        KeyCode::KeyH => KEY_H,
        KeyCode::KeyJ => KEY_J,
        KeyCode::KeyK => KEY_K,
        KeyCode::KeyL => KEY_L,
        KeyCode::Semicolon => KEY_SEMICOLON,
        KeyCode::Quote => KEY_APOSTROPHE,
        KeyCode::Backquote => KEY_GRAVE,
        KeyCode::ShiftLeft => KEY_LEFTSHIFT,
        KeyCode::Backslash => KEY_BACKSLASH,
        KeyCode::KeyZ => KEY_Z,
        KeyCode::KeyX => KEY_X,
        KeyCode::KeyC => KEY_C,
        KeyCode::KeyV => KEY_V,
        KeyCode::KeyB => KEY_B,
        KeyCode::KeyN => KEY_N,
        KeyCode::KeyM => KEY_M,
        KeyCode::Comma => KEY_COMMA,
        KeyCode::Period => KEY_DOT,
        KeyCode::Slash => KEY_SLASH,
        KeyCode::ShiftRight => KEY_RIGHTSHIFT,
        KeyCode::AltLeft => KEY_LEFTALT,
        KeyCode::Space => KEY_SPACE,
        KeyCode::CapsLock => KEY_CAPSLOCK,
        KeyCode::F1 => KEY_F1,
        KeyCode::F2 => KEY_F2,
        KeyCode::F3 => KEY_F3,
        KeyCode::F4 => KEY_F4,
        KeyCode::F5 => KEY_F5,
        KeyCode::F6 => KEY_F6,
        KeyCode::F7 => KEY_F7,
        KeyCode::F8 => KEY_F8,
        KeyCode::F9 => KEY_F9,
        KeyCode::F10 => KEY_F10,
        KeyCode::F11 => KEY_F11,
        KeyCode::F12 => KEY_F12,
        KeyCode::ControlRight => KEY_RIGHTCTRL,
        KeyCode::AltRight => KEY_RIGHTALT,
        KeyCode::Home => KEY_HOME,
        KeyCode::ArrowUp => KEY_UP,
        KeyCode::PageUp => KEY_PAGEUP,
        KeyCode::ArrowLeft => KEY_LEFT,
        KeyCode::ArrowRight => KEY_RIGHT,
        KeyCode::End => KEY_END,
        KeyCode::ArrowDown => KEY_DOWN,
        KeyCode::PageDown => KEY_PAGEDOWN,
        KeyCode::Insert => KEY_INSERT,
        KeyCode::Delete => KEY_DELETE,
        _ => return None,
    })
}

fn winit_mouse_button_to_evdev(button: MouseButton) -> Option<u16> {
    match button {
        MouseButton::Left => Some(line_common_linux::BTN_LEFT),
        MouseButton::Right => Some(line_common_linux::BTN_RIGHT),
        MouseButton::Middle => Some(line_common_linux::BTN_MIDDLE),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenterCommand {
    Wake,
    SetVisible(bool),
}

struct FrameSlot {
    pending: Mutex<Option<Frame>>,
    free_buffers: Mutex<Vec<Vec<u8>>>,
}

const MAX_FREE_BUFFERS: usize = 4;

#[derive(Clone)]
pub struct FrameSender {
    slot: Arc<FrameSlot>,
    wake: EventLoopProxy<PresenterCommand>,
}

impl FrameSender {
    pub fn send(&self, frame: Frame) {
        let previous = {
            let mut pending = self.slot.pending.lock().expect("frame slot mutex poisoned");
            pending.replace(frame)
        };
        if let Some(mut stale) = previous {
            let mut free = self
                .slot
                .free_buffers
                .lock()
                .expect("free buffer list mutex poisoned");
            if free.len() < MAX_FREE_BUFFERS {
                stale.bytes.clear();
                free.push(stale.bytes);
            }
        }
        let _ = self.wake.send_event(PresenterCommand::Wake);
    }

    #[must_use]
    pub fn take_free_buffer(&self) -> Vec<u8> {
        self.slot
            .free_buffers
            .lock()
            .expect("free buffer list mutex poisoned")
            .pop()
            .unwrap_or_default()
    }

    pub fn set_visible(&self, visible: bool) {
        let _ = self.wake.send_event(PresenterCommand::SetVisible(visible));
    }
}

pub struct Presenter {
    event_loop: EventLoop<PresenterCommand>,
    slot: Arc<FrameSlot>,
    sender: FrameSender,
    input_consumer: Option<Box<dyn Fn(InputSignal) + Send>>,
    start_visible: bool,
}

impl Presenter {
    pub fn new() -> Result<Self, winit::error::EventLoopError> {
        let event_loop = EventLoop::<PresenterCommand>::with_user_event()
            .with_any_thread(true)
            .build()?;
        let wake = event_loop.create_proxy();
        let slot = Arc::new(FrameSlot {
            pending: Mutex::new(None),
            free_buffers: Mutex::new(Vec::new()),
        });
        let sender = FrameSender {
            slot: slot.clone(),
            wake,
        };
        Ok(Self {
            event_loop,
            slot,
            sender,
            input_consumer: None,
            start_visible: true,
        })
    }

    #[must_use]
    pub fn hidden_at_startup(mut self) -> Self {
        self.start_visible = false;
        self
    }

    pub fn sender(&self) -> FrameSender {
        self.sender.clone()
    }

    pub fn set_input_consumer(&mut self, consumer: impl Fn(InputSignal) + Send + 'static) {
        self.input_consumer = Some(Box::new(consumer));
    }

    pub fn run(self) -> Result<(), winit::error::EventLoopError> {
        self.event_loop.set_control_flow(ControlFlow::Wait);
        let mut app = PresenterApp {
            start_visible: self.start_visible,
            slot: self.slot,
            state: None,
            last_frame: None,
            input_consumer: self.input_consumer,
            last_cursor_pos: None,
        };
        self.event_loop.run_app(&mut app)
    }
}

const TEXTURE_POOL_SIZE: usize = 3;

struct SourceTexture {
    texture: wgpu::Texture,
    bind_group: wgpu::BindGroup,
}

struct GpuState {
    window: std::sync::Arc<Window>,
    surface: wgpu::Surface<'static>,
    device: wgpu::Device,
    queue: wgpu::Queue,
    surface_size: winit::dpi::PhysicalSize<u32>,
    surface_config: wgpu::SurfaceConfiguration,
    blit_pipeline: wgpu::RenderPipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    texture_pool: Vec<SourceTexture>,
    next_pool_index: usize,
    pool_frame_size: (u32, u32),
}

fn build_texture_pool(
    device: &wgpu::Device,
    layout: &wgpu::BindGroupLayout,
    sampler: &wgpu::Sampler,
    width: u32,
    height: u32,
) -> Vec<SourceTexture> {
    (0..TEXTURE_POOL_SIZE)
        .map(|i| {
            let texture = device.create_texture(&wgpu::TextureDescriptor {
                label: Some("drm-dumb-buffer-frame-pool"),
                size: wgpu::Extent3d {
                    width: width.max(1),
                    height: height.max(1),
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::Bgra8Unorm,
                usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
                view_formats: &[],
            });
            let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
            let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: Some("drm-frame-blit-bind-group"),
                layout,
                entries: &[
                    wgpu::BindGroupEntry {
                        binding: 0,
                        resource: wgpu::BindingResource::TextureView(&view),
                    },
                    wgpu::BindGroupEntry {
                        binding: 1,
                        resource: wgpu::BindingResource::Sampler(sampler),
                    },
                ],
            });
            let _ = i;
            SourceTexture {
                texture,
                bind_group,
            }
        })
        .collect()
}

const BLIT_SHADER: &str = r"
struct VertexOutput {
    @builtin(position) clip_position: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) vertex_index: u32) -> VertexOutput {
    var out: VertexOutput;
    let x = f32(i32(vertex_index) - 1);
    let y = f32(i32(vertex_index & 1u) * 2 - 1);
    out.clip_position = vec4<f32>(x, y, 0.0, 1.0);
    out.uv = vec2<f32>((x + 1.0) * 0.5, 1.0 - (y + 1.0) * 0.5);
    return out;
}

@group(0) @binding(0) var source_texture: texture_2d<f32>;
@group(0) @binding(1) var source_sampler: sampler;

@fragment
fn fs_main(in: VertexOutput) -> @location(0) vec4<f32> {
    return textureSample(source_texture, source_sampler, in.uv);
}
";

struct PresenterApp {
    start_visible: bool,
    slot: Arc<FrameSlot>,
    state: Option<GpuState>,
    last_frame: Option<Frame>,
    input_consumer: Option<Box<dyn Fn(InputSignal) + Send>>,
    last_cursor_pos: Option<(f64, f64)>,
}

impl PresenterApp {
    fn present(&mut self, frame: &Frame) {
        let Some(state) = &mut self.state else {
            return;
        };
        if state.pool_frame_size != (frame.width, frame.height) {
            state.texture_pool = build_texture_pool(
                &state.device,
                &state.bind_group_layout,
                &state.sampler,
                frame.width,
                frame.height,
            );
            state.pool_frame_size = (frame.width, frame.height);
            state.next_pool_index = 0;
        }
        let pool_len = state.texture_pool.len();
        let index = state.next_pool_index;
        state.next_pool_index = (index + 1) % pool_len;
        let entry = &state.texture_pool[index];
        state.queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &entry.texture,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            &frame.bytes,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(frame.pitch),
                rows_per_image: Some(frame.height),
            },
            wgpu::Extent3d {
                width: frame.width,
                height: frame.height,
                depth_or_array_layers: 1,
            },
        );
        let Ok(surface_texture) = state.surface.get_current_texture() else {
            return;
        };
        let surface_view = surface_texture
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());
        let mut encoder = state
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor::default());
        {
            let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("drm-frame-blit-pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &surface_view,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                    depth_slice: None,
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
            });
            pass.set_pipeline(&state.blit_pipeline);
            pass.set_bind_group(0, &entry.bind_group, &[]);
            pass.draw(0..3, 0..1);
        }
        state.queue.submit(Some(encoder.finish()));
        surface_texture.present();
    }
}

impl ApplicationHandler<PresenterCommand> for PresenterApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.state.is_some() {
            return;
        }
        let window_attrs = Window::default_attributes()
            .with_title("line virtual display")
            .with_visible(self.start_visible)
            .with_inner_size(winit::dpi::PhysicalSize::new(1920u32, 1080u32));
        let Ok(window) = event_loop.create_window(window_attrs) else {
            return;
        };
        let window = std::sync::Arc::new(window);
        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor {
            backends: wgpu::Backends::DX12,
            ..Default::default()
        });
        let Ok(surface) = instance.create_surface(window.clone()) else {
            return;
        };
        let adapter_result =
            pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::HighPerformance,
                compatible_surface: Some(&surface),
                force_fallback_adapter: false,
            }));
        let Ok(adapter) = adapter_result else {
            return;
        };
        let device_result = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("line-presenter"),
            ..Default::default()
        }));
        let Ok((device, queue)) = device_result else {
            return;
        };
        let size = window.inner_size();
        let caps = surface.get_capabilities(&adapter);
        let surface_format = caps
            .formats
            .iter()
            .copied()
            .find(|f| *f == wgpu::TextureFormat::Bgra8Unorm)
            .unwrap_or(caps.formats[0]);
        let present_mode = caps
            .present_modes
            .iter()
            .copied()
            .find(|m| *m == wgpu::PresentMode::Mailbox)
            .unwrap_or(wgpu::PresentMode::Fifo);
        let alpha_mode = caps
            .alpha_modes
            .iter()
            .copied()
            .find(|m| *m == wgpu::CompositeAlphaMode::Opaque)
            .unwrap_or(caps.alpha_modes[0]);
        let surface_config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_DST,
            format: surface_format,
            width: size.width.max(1),
            height: size.height.max(1),
            present_mode,
            desired_maximum_frame_latency: 2,
            alpha_mode,
            view_formats: vec![],
        };
        surface.configure(&device, &surface_config);

        let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("drm-frame-blit-bind-group-layout"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });
        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("drm-frame-blit-sampler"),
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            address_mode_w: wgpu::AddressMode::ClampToEdge,
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            mipmap_filter: wgpu::FilterMode::Nearest,
            ..Default::default()
        });
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("drm-frame-blit-shader"),
            source: wgpu::ShaderSource::Wgsl(BLIT_SHADER.into()),
        });
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("drm-frame-blit-pipeline-layout"),
            bind_group_layouts: &[&bind_group_layout],
            push_constant_ranges: &[],
        });
        let blit_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("drm-frame-blit-pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: surface_format,
                    blend: Some(wgpu::BlendState::REPLACE),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview: None,
            cache: None,
        });
        let texture_pool = build_texture_pool(&device, &bind_group_layout, &sampler, 1, 1);
        self.state = Some(GpuState {
            window,
            surface,
            device,
            queue,
            surface_size: size,
            surface_config,
            blit_pipeline,
            bind_group_layout,
            sampler,
            texture_pool,
            next_pool_index: 0,
            pool_frame_size: (1, 1),
        });
        if self.last_frame.is_some()
            && let Some(state) = &self.state
        {
            state.window.request_redraw();
        }
    }

    fn user_event(&mut self, _event_loop: &ActiveEventLoop, event: PresenterCommand) {
        if let PresenterCommand::SetVisible(visible) = event {
            if let Some(state) = &self.state {
                state.window.set_visible(visible);
                if visible {
                    state.window.request_redraw();
                }
            }
            return;
        }
        let latest = self
            .slot
            .pending
            .lock()
            .expect("frame slot mutex poisoned")
            .take();
        if let Some(frame) = latest {
            self.last_frame = Some(frame);
            if let Some(state) = &self.state {
                state.window.request_redraw();
            }
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        match event {
            WindowEvent::CloseRequested => event_loop.exit(),
            WindowEvent::Resized(new_size) => {
                let Some(state) = &mut self.state else {
                    return;
                };
                if new_size.width == 0 || new_size.height == 0 {
                    return;
                }
                state.surface_size = new_size;
                state.surface_config.width = new_size.width;
                state.surface_config.height = new_size.height;
                state
                    .surface
                    .configure(&state.device, &state.surface_config);
                state.window.request_redraw();
            }
            WindowEvent::RedrawRequested => {
                if let Some(frame) = self.last_frame.take() {
                    self.present(&frame);
                    self.last_frame = Some(frame);
                }
            }
            WindowEvent::KeyboardInput { event, .. } => {
                let Some(consumer) = &self.input_consumer else {
                    return;
                };
                let PhysicalKey::Code(code) = event.physical_key else {
                    return;
                };
                let Some(evdev_code) = winit_keycode_to_evdev(code) else {
                    return;
                };
                let value = match event.state {
                    ElementState::Pressed if event.repeat => 2,
                    ElementState::Pressed => 1,
                    ElementState::Released => 0,
                };
                consumer(InputSignal::Key(evdev_code, value));
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let Some(consumer) = &self.input_consumer else {
                    return;
                };
                let Some(evdev_code) = winit_mouse_button_to_evdev(button) else {
                    return;
                };
                let value = match state {
                    ElementState::Pressed => 1,
                    ElementState::Released => 0,
                };
                consumer(InputSignal::Key(evdev_code, value));
            }
            WindowEvent::CursorMoved { position, .. } => {
                let Some(consumer) = &self.input_consumer else {
                    return;
                };
                let (scale_x, scale_y) = self.last_frame.as_ref().map_or((1.0, 1.0), |frame| {
                    self.state.as_ref().map_or((1.0, 1.0), |state| {
                        let visible_w = frame.width.min(state.surface_size.width);
                        let visible_h = frame.height.min(state.surface_size.height);
                        (
                            f64::from(visible_w) / f64::from(state.surface_size.width.max(1)),
                            f64::from(visible_h) / f64::from(state.surface_size.height.max(1)),
                        )
                    })
                });
                if let Some((last_x, last_y)) = self.last_cursor_pos {
                    let mapped_x = position.x * scale_x;
                    let mapped_y = position.y * scale_y;
                    #[allow(clippy::cast_possible_truncation)]
                    let dx = (mapped_x - last_x) as i32;
                    #[allow(clippy::cast_possible_truncation)]
                    let dy = (mapped_y - last_y) as i32;
                    if dx != 0 || dy != 0 {
                        consumer(InputSignal::RelMotion(dx, dy));
                    }
                    self.last_cursor_pos = Some((last_x + f64::from(dx), last_y + f64::from(dy)));
                } else {
                    self.last_cursor_pos = Some((position.x * scale_x, position.y * scale_y));
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let Some(consumer) = &self.input_consumer else {
                    return;
                };
                if let winit::event::MouseScrollDelta::LineDelta(_, y) = delta {
                    #[allow(clippy::cast_possible_truncation)]
                    let steps = y as i32;
                    if steps != 0 {
                        consumer(InputSignal::Rel(line_common_linux::REL_WHEEL, steps));
                    }
                }
            }
            _ => {}
        }
    }
}
